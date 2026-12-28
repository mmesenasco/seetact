"""Runtime-managed sources (ADR 0020): CRUD over the API, one lifecycle, revisions."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import text
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import ConfigError, Settings
from teufelsberg.plugins.api import CollectorPlugin, EventIn, PluginContext
from teufelsberg.plugins.registry import register

from .conftest import csrf_header, login
from .helpers import run_sql
from .ingest_support import SECRET, push, runtime_of

API = "/api/v1/sources"


class TickCollector(CollectorPlugin):
    """A pull plugin that counts how many of its tasks are running."""

    name = "tick"
    mode = "pull"
    running = 0

    def default_freshness_s(self, options: Any) -> int:
        return 3600

    async def run(self, ctx: PluginContext) -> None:
        import asyncio

        TickCollector.running += 1
        try:
            await asyncio.Event().wait()
        finally:
            TickCollector.running -= 1


register("tick", TickCollector)


@pytest.fixture
def admin(ingest_client: TestClient) -> TestClient:
    assert login(ingest_client) == 303
    ingest_client.headers.update(csrf_header(ingest_client))
    return ingest_client


def _create(client: TestClient, name: str = "canary2", **body: Any) -> Any:
    return client.post(API, json={"name": name, "plugin": "opencanary", **body})


def _token(client: TestClient, name: str) -> str:
    response = client.post(f"{API}/{name}/tokens", json={"name": "t"})
    assert response.status_code == 201
    token: str = response.json()["token"]
    return token


def _actions(client: TestClient) -> list[tuple[str, dict[str, Any]]]:
    rows = run_sql(
        runtime_of(client).settings,
        text("SELECT action, details FROM audit_entry WHERE action LIKE 'source.%' ORDER BY seq"),
    )
    return [(a, d if isinstance(d, dict) else json.loads(d)) for a, d in rows]


# --- create ----------------------------------------------------------------------------


def test_create_then_push_with_a_token(admin: TestClient) -> None:
    created = _create(admin, allowed_ips=["198.51.100.0/24"])
    assert created.status_code == 201
    assert created.json()["origin"] == "runtime"
    assert created.json()["revision"] == 1
    token = _token(admin, "canary2")
    assert push(admin, "canary2", {"logtype": 1001}, secret=token).status_code == 202
    listing = {s["name"]: s for s in admin.get(API).json()}
    assert listing["canary2"]["origin"] == "runtime"
    assert listing["echo"]["origin"] == "config"


def test_runtime_source_survives_a_restart(ingest_settings: Callable[..., Settings]) -> None:
    settings = ingest_settings()
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        assert _create(c).status_code == 201
        token = _token(c, "canary2")
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c2:
        assert push(c2, "canary2", {"logtype": 1001}, secret=token).status_code == 202


@pytest.mark.parametrize(
    ("body", "status", "where"),
    [
        ({"name": "echo", "plugin": "opencanary"}, 409, "name"),
        ({"name": "x1", "plugin": "no-such"}, 422, "plugin"),
        ({"name": "x2", "plugin": "opencanary", "options": {"typo": 1}}, 422, "typo"),
        (
            {
                "name": "x3",
                "plugin": "crowdsec",
                "options": {"lapi_url": "http://192.0.2.18", "bouncer_key_file": "/etc/passwd"},
            },
            422,
            "bouncer_key_file",
        ),
        ({"name": "x4", "plugin": "opencanary", "secret_file": "/etc/passwd"}, 422, "secret_file"),
        ({"name": "x5", "plugin": "opencanary", "site": "nowhere"}, 422, "site"),
        ({"name": "Bad Name", "plugin": "opencanary"}, 422, "name"),
    ],
)
def test_create_is_validated(
    admin: TestClient, body: dict[str, Any], status: int, where: str
) -> None:
    response = admin.post(API, json=body)
    assert response.status_code == status
    assert where in json.dumps(response.json())
    assert "/etc/passwd" not in json.dumps(response.json())


# --- update, revisions -----------------------------------------------------------------


def test_patch_takes_effect_at_once_and_bumps_the_revision(admin: TestClient) -> None:
    _create(admin, allowed_ips=["192.0.2.0/24"])
    token = _token(admin, "canary2")
    before = runtime_of(admin).sources["canary2"].config_version
    assert push(admin, "canary2", {"logtype": 1001}, secret=token).status_code == 403
    response = admin.patch(f"{API}/canary2", json={"allowed_ips": ["198.51.100.0/24"]})
    assert response.status_code == 200
    assert response.json()["revision"] == 2
    assert runtime_of(admin).sources["canary2"].config_version != before
    assert push(admin, "canary2", {"logtype": 1001}, secret=token).status_code == 202


def test_patch_keeps_rate_windows(admin: TestClient) -> None:
    _create(admin, hard_limit_per_min=2)
    token = _token(admin, "canary2")
    for _ in range(2):
        assert push(admin, "canary2", {"logtype": 1001}, secret=token).status_code == 202
    admin.patch(f"{API}/canary2", json={"dedup_window_s": 60})
    assert push(admin, "canary2", {"logtype": 1001}, secret=token).status_code == 429


@pytest.mark.parametrize("field", ["name", "plugin", "site", "secret_file"])
def test_immutable_or_forbidden_fields(admin: TestClient, field: str) -> None:
    _create(admin)
    response = admin.patch(f"{API}/canary2", json={field: "x"})
    assert response.status_code == 422


def test_config_sources_are_read_only(admin: TestClient) -> None:
    assert admin.patch(f"{API}/echo", json={"dedup_window_s": 1}).status_code == 409
    assert admin.delete(f"{API}/echo").status_code == 409


def test_if_match(admin: TestClient) -> None:
    _create(admin)
    etag = admin.get(f"{API}/canary2").headers["etag"]
    assert etag == '"1"'
    ok = admin.patch(f"{API}/canary2", json={"dedup_window_s": 10}, headers={"If-Match": etag})
    assert ok.status_code == 200
    stale = admin.patch(f"{API}/canary2", json={"dedup_window_s": 20}, headers={"If-Match": etag})
    assert stale.status_code == 412
    assert stale.json()["revision"] == 2
    assert stale.json()["definition"]["dedup_window_s"] == 10
    # without If-Match the last write wins
    assert admin.patch(f"{API}/canary2", json={"dedup_window_s": 30}).status_code == 200


# --- disable, retire, restore ------------------------------------------------------------


def test_disable_keeps_tokens(admin: TestClient) -> None:
    _create(admin)
    token = _token(admin, "canary2")
    admin.patch(f"{API}/canary2", json={"enabled": False})
    assert push(admin, "canary2", {"logtype": 1001}, secret=token).status_code == 401
    admin.patch(f"{API}/canary2", json={"enabled": True})
    assert push(admin, "canary2", {"logtype": 1001}, secret=token).status_code == 202
    toggles = [a for a, _ in _actions(admin) if a in ("source.disabled", "source.reenabled")]
    assert toggles == ["source.disabled", "source.reenabled"]


def test_retire_and_restore(admin: TestClient) -> None:
    _create(admin)
    token = _token(admin, "canary2")
    push(admin, "canary2", {"logtype": 2000, "src_host": "203.0.113.9"}, secret=token)
    source_id = runtime_of(admin).sources["canary2"].id
    assert admin.delete(f"{API}/canary2").status_code == 204
    assert push(admin, "canary2", {"logtype": 1001}, secret=token).status_code == 401
    assert "canary2" not in {s["name"] for s in admin.get(API).json()}
    retired = {s["name"]: s for s in admin.get(API, params={"include": "retired"}).json()}
    assert retired["canary2"]["status"] == "retired"
    tokens = admin.get(f"{API}/canary2/tokens").json()
    assert all(t["revoked_at"] for t in tokens)
    assert len(run_sql(runtime_of(admin).settings, text("SELECT id FROM event"))) == 1
    assert _create(admin).status_code == 409  # the name stays reserved
    assert admin.post(f"{API}/canary2/restore").status_code == 200
    assert runtime_of(admin).sources["canary2"].id == source_id  # same row
    assert push(admin, "canary2", {"logtype": 1001}, secret=token).status_code == 401
    new = _token(admin, "canary2")
    assert push(admin, "canary2", {"logtype": 1001}, secret=new).status_code == 202


def test_retire_during_a_request_does_not_fail_it(admin: TestClient) -> None:
    _create(admin)
    token = _token(admin, "canary2")
    rt = runtime_of(admin)
    src = rt.sources["canary2"]
    original = src.plugin.parse_push

    def parse_and_retire(body: bytes, options: object = None) -> list[EventIn]:
        rt.sources.pop("canary2")  # as a concurrent retire would
        return original(body)

    src.plugin.parse_push = parse_and_retire  # type: ignore[method-assign]
    response = push(admin, "canary2", {"logtype": 2000, "src_host": "203.0.113.9"}, secret=token)
    assert response.status_code == 202


def test_pull_plugin_task_follows_the_lifecycle(admin: TestClient) -> None:
    base = TickCollector.running
    assert admin.post(API, json={"name": "ticker", "plugin": "tick"}).status_code == 201
    admin.portal.call(_settle)  # type: ignore[union-attr]
    assert TickCollector.running == base + 1
    admin.delete(f"{API}/ticker")
    admin.portal.call(_settle)  # type: ignore[union-attr]
    assert TickCollector.running == base


async def _settle() -> None:
    import asyncio

    for _ in range(5):
        await asyncio.sleep(0)


# --- config lifecycle ---------------------------------------------------------------------


def test_yaml_removal_retires_and_redeclaring_restores(
    make_settings: Callable[..., Settings], secret_file: Path
) -> None:
    echo = {"name": "echo", "plugin": "echo", "secret_file": secret_file}
    other = {"name": "other", "plugin": "opencanary"}
    first = make_settings(sources=[echo, other])
    with TestClient(create_app(first)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        token = _token(c, "other")
        assert push(c, "other", {"logtype": 1001}, secret=token).status_code == 202
    with TestClient(create_app(make_settings(sources=[echo]))) as c2:
        statuses = dict(run_sql(first, text("SELECT config_ref, status FROM source")))
        assert statuses["other"] == "retired"
    with TestClient(create_app(first)) as c3:
        statuses = dict(run_sql(first, text("SELECT config_ref, status FROM source")))
        assert statuses["other"] == "pending"
        assert push(c3, "other", {"logtype": 1001}, secret=token).status_code == 401
    actions = [r[0] for r in run_sql(first, text("SELECT action FROM audit_entry ORDER BY seq"))]
    assert "source.retired" in actions
    assert "source.restored" in actions
    assert "ingest_token.revoked" in actions
    assert c2 is not None


def test_yaml_enabled_false_disables(
    make_settings: Callable[..., Settings], secret_file: Path
) -> None:
    settings = make_settings(
        sources=[{"name": "echo", "plugin": "echo", "secret_file": secret_file, "enabled": False}]
    )
    with TestClient(create_app(settings)) as c:
        assert push(c, "echo", {"events": []}, secret=SECRET).status_code == 401
        statuses = dict(run_sql(settings, text("SELECT config_ref, status FROM source")))
        assert statuses["echo"] == "disabled"


def test_yaml_cannot_take_over_an_api_source(
    ingest_settings: Callable[..., Settings], make_settings: Callable[..., Settings]
) -> None:
    with TestClient(create_app(ingest_settings())) as c:
        login(c)
        c.headers.update(csrf_header(c))
        assert _create(c, name="taken").status_code == 201
    clash = make_settings(sources=[{"name": "taken", "plugin": "opencanary"}])
    with pytest.raises(ConfigError, match="taken"), TestClient(create_app(clash)):
        pass


# --- audit and scopes ---------------------------------------------------------------------


def test_audit_has_no_option_values(admin: TestClient) -> None:
    admin.post(
        API,
        json={
            "name": "lapi",
            "plugin": "crowdsec",
            "options": {"liveness_interval_s": 123},
        },
    )
    admin.patch(f"{API}/lapi", json={"options": {"liveness_interval_s": 456}})
    entries = [d for a, d in _actions(admin) if d.get("source") == "lapi" or "fields" in d]
    dumped = json.dumps(entries)
    assert "123" not in dumped
    assert "456" not in dumped
    updated = [d for a, d in _actions(admin) if a == "source.updated"][-1]
    assert updated["fields"] == ["options"]
    assert updated["revision"] == 2
    assert updated["origin"] == "runtime"


def test_read_scope_cannot_change_sources(admin: TestClient) -> None:
    read = admin.post("/api/v1/tokens", json={"name": "r", "scopes": ["read"]}).json()["token"]
    admin.cookies.clear()
    bearer = {"Authorization": f"Bearer {read}"}
    assert admin.get(API, headers=bearer).status_code == 200
    assert admin.get(f"{API}/echo", headers=bearer).status_code == 200
    assert (
        admin.post(API, json={"name": "z", "plugin": "opencanary"}, headers=bearer).status_code
        == 403
    )
    assert admin.delete(f"{API}/echo", headers=bearer).status_code == 403


# --- CLI and cross-process refresh --------------------------------------------------------


def test_cli_changes_reach_a_running_server(
    ingest_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    import os

    from teufelsberg.__main__ import main

    from .conftest import VAULT_KEY

    rt = runtime_of(ingest_client)
    for var in list(os.environ):
        if var.startswith("TEUFELSBERG_"):
            monkeypatch.delenv(var)
    cfg = tmp_path / "cli.yaml"
    cfg.write_text("sites:\n  - name: default\n", encoding="utf-8")  # no sources: nothing retired
    monkeypatch.setenv("TEUFELSBERG_CONFIG", str(cfg))
    monkeypatch.setenv("TEUFELSBERG_DATA_DIR", str(rt.settings.data_dir))
    monkeypatch.setenv("TEUFELSBERG_DATABASE__URL", rt.settings.database_url)
    monkeypatch.setenv("TEUFELSBERG_SECRETS__VAULT_KEY", VAULT_KEY)

    assert main(["source", "create", "cli-canary", "--plugin", "opencanary"]) == 0
    assert (
        main(
            [
                "source",
                "create",
                "bad",
                "--plugin",
                "crowdsec",
                "--option",
                "bouncer_key_file=/etc/passwd",
                "--option",
                "lapi_url=http://192.0.2.18",
            ]
        )
        == 1
    )
    capsys.readouterr()
    assert main(["source", "list"]) == 0
    listing = capsys.readouterr().out
    assert "cli-canary" in listing
    assert "echo" in listing  # the server's YAML sources are untouched
    assert "retired" not in listing

    ingest_client.portal.call(rt.registry.refresh)  # type: ignore[union-attr]
    login(ingest_client)
    ingest_client.headers.update(csrf_header(ingest_client))
    token = _token(ingest_client, "cli-canary")
    assert push(ingest_client, "cli-canary", {"logtype": 1001}, secret=token).status_code == 202

    assert main(["source", "retire", "cli-canary"]) == 0
    ingest_client.portal.call(rt.registry.refresh)  # type: ignore[union-attr]
    assert push(ingest_client, "cli-canary", {"logtype": 1001}, secret=token).status_code == 401
    assert main(["source", "show", "cli-canary"]) == 0
    assert '"status": "retired"' in capsys.readouterr().out
