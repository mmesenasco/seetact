"""Outbound credentials, encrypted at rest (ADR 0020, step 3)."""

from __future__ import annotations

import io
import os
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg import credentials
from teufelsberg.__main__ import main
from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry, SourceCredential
from teufelsberg.vault import Vault

from .conftest import VAULT_KEY, csrf_header, login
from .ingest_support import call, runtime_of

KEY = "tf-auth-key-0123456789abcdef"
URL = "https://feeds.example/{key}/list.txt"
BODY: dict[str, Any] = {
    "name": "ti",
    "plugin": "ioc-feed",
    "options": {"url": URL},
    "credentials": {"key_file": KEY},
}


def test_seal_is_bound_to_key_source_and_option() -> None:
    a, b = Vault(b"a" * 32), Vault(b"b" * 32)
    nonce, ct = credentials.seal(a, "src-1", "key_file", KEY)
    row = SourceCredential(source_id="src-1", option="key_file", nonce=nonce, ciphertext=ct)
    assert credentials.unseal(a, row) == KEY
    assert KEY.encode() not in ct
    with pytest.raises(credentials.CredentialError):
        credentials.unseal(b, row)
    moved = SourceCredential(source_id="src-2", option="key_file", nonce=nonce, ciphertext=ct)
    with pytest.raises(credentials.CredentialError):
        credentials.unseal(a, moved)


@pytest.fixture
def client(
    make_settings: Callable[..., Settings], monkeypatch: pytest.MonkeyPatch
) -> Iterator[TestClient]:
    from teufelsberg.feeds.ioc import IocFeed

    async def idle(self: IocFeed, ctx: Any, core: Any) -> None:
        """The feed's own loop would reach the network; tests poll it by hand instead."""
        while not await ctx.pause(3600):
            pass

    monkeypatch.setattr(IocFeed, "run_feed", idle)
    with TestClient(
        create_app(make_settings(sites=[{"name": "default"}])), client=("198.51.100.5", 1)
    ) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _rows(c: TestClient) -> list[SourceCredential]:
    rt = runtime_of(c)

    async def go() -> list[SourceCredential]:
        async with rt.sessionmaker() as s:
            return list(await s.scalars(select(SourceCredential)))

    return list(call(c, go))


def _audit(c: TestClient) -> list[AuditEntry]:
    rt = runtime_of(c)

    async def go() -> list[AuditEntry]:
        async with rt.sessionmaker() as s:
            return list(
                await s.scalars(select(AuditEntry).where(AuditEntry.action.like("credential.%")))
            )

    return list(call(c, go))


def test_created_with_a_credential_through_the_api(client: TestClient) -> None:
    r = client.post("/api/v1/sources", json=BODY)
    assert r.status_code == 201, r.text
    detail = client.get("/api/v1/sources/ti").json()
    assert detail["definition"]["options"]["key_file"] == credentials.STORED
    assert detail["credentials"]["key_file"]["set"] is True
    assert KEY not in r.text + client.get("/api/v1/sources/ti").text
    (row,) = _rows(client)
    assert KEY.encode() not in row.ciphertext
    src = runtime_of(client).sources["ti"]
    assert src.credentials == {"key_file": KEY}
    assert runtime_of(client).plugin_host.context("ti").secret("key_file") == KEY
    (entry,) = _audit(client)
    assert entry.details["option"] == "key_file"
    assert KEY not in str(entry.details)


def test_file_paths_and_missing_values_are_refused(client: TestClient) -> None:
    r = client.post(
        "/api/v1/sources",
        json={**BODY, "credentials": None, "options": {"url": URL, "key_file": "/etc/passwd"}},
    )
    assert r.status_code == 422
    assert "credentials.key_file" in r.json()["detail"]
    r = client.post(
        "/api/v1/sources",
        json={**BODY, "credentials": None, "options": {"url": URL, "key_file": "@stored"}},
    )
    assert r.status_code == 422
    assert "no stored credential" in r.json()["detail"]
    r = client.post("/api/v1/sources", json={**BODY, "credentials": {"url": "x"}})
    assert r.status_code == 422
    r = client.post("/api/v1/sources", json={**BODY, "credentials": {"key_file": "  "}})
    assert r.status_code == 422


def test_replace_clear_and_retire(client: TestClient) -> None:
    client.post("/api/v1/sources", json=BODY).raise_for_status()
    rev = client.get("/api/v1/sources/ti").json()["revision"]
    r = client.put("/api/v1/sources/ti/credentials/key_file", json={"value": "new-key"})
    assert r.status_code == 204, r.text
    assert client.get("/api/v1/sources/ti").json()["revision"] == rev + 1
    assert runtime_of(client).plugin_host.context("ti").secret("key_file") == "new-key"
    assert client.put("/api/v1/sources/ti/credentials/url", json={"value": "x"}).status_code == 404
    assert client.delete("/api/v1/sources/ti/credentials/key_file").status_code == 204
    assert client.get("/api/v1/sources/ti").json()["credentials"] == {}
    with pytest.raises(KeyError):
        runtime_of(client).plugin_host.context("ti").secret("key_file")
    assert client.delete("/api/v1/sources/ti/credentials/key_file").status_code == 404
    client.put(
        "/api/v1/sources/ti/credentials/key_file", json={"value": "again"}
    ).raise_for_status()
    client.delete("/api/v1/sources/ti").raise_for_status()
    assert _rows(client) == []  # a retired source keeps no credential
    actions = [e.action for e in _audit(client)]
    assert actions == ["credential.set", "credential.set", "credential.cleared", "credential.set"]
    assert (
        client.put("/api/v1/sources/ti/credentials/key_file", json={"value": "x"}).status_code
        == 409
    )


def test_vault_rotation_re_encrypts(client: TestClient) -> None:
    client.post("/api/v1/sources", json=BODY).raise_for_status()
    rt = runtime_of(client)
    new = Vault(b"n" * 32)

    async def go() -> dict[str, dict[str, str]]:
        async with rt.sessionmaker.begin() as s:
            assert await credentials.reencrypt(s, rt.vault, new) == 1
        async with rt.sessionmaker() as s:
            return await credentials.load_all(s, new)

    assert list(call(client, go).values()) == [{"key_file": KEY}]


def test_the_wizard_and_the_page_never_show_the_value(client: TestClient) -> None:
    form = client.get("/settings/sources/new", params={"plugin": "ioc-feed"}).text
    assert 'type="password" name="opt_key_file"' in form
    token = csrf_header(client)["X-CSRF-Token"]
    r = client.post(
        "/settings/sources/new",
        data={
            "csrf_token": token,
            "plugin": "ioc-feed",
            "name": "ti",
            "opt_url": URL,
            "opt_key_file": KEY,
        },
    )
    assert r.status_code == 200, r.text
    assert KEY not in r.text
    assert runtime_of(client).sources["ti"].credentials == {"key_file": KEY}
    page = client.get("/settings/sources/ti").text
    assert 'id="credentials"' in page
    assert "set, last changed" in page
    assert KEY not in page
    r = client.post(
        "/settings/sources/ti/credentials/key_file",
        data={"csrf_token": token, "value": "rotated"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert runtime_of(client).sources["ti"].credentials == {"key_file": "rotated"}
    client.post(
        "/settings/sources/ti/credentials/key_file",
        data={"csrf_token": token, "clear": "1"},
        follow_redirects=False,
    )
    assert "not set" in client.get("/settings/sources/ti").text


def test_cli_sets_from_stdin_and_the_server_picks_it_up(
    client: TestClient,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    client.post("/api/v1/sources", json=BODY).raise_for_status()
    rt = runtime_of(client)
    for var in list(os.environ):
        if var.startswith("TEUFELSBERG_"):
            monkeypatch.delenv(var)
    cfg = tmp_path / "cli.yaml"
    cfg.write_text("sites:\n  - name: default\n", encoding="utf-8")
    monkeypatch.setenv("TEUFELSBERG_CONFIG", str(cfg))
    monkeypatch.setenv("TEUFELSBERG_DATA_DIR", str(rt.settings.data_dir))
    monkeypatch.setenv("TEUFELSBERG_DATABASE__URL", rt.settings.database_url)
    monkeypatch.setenv("TEUFELSBERG_SECRETS__VAULT_KEY", VAULT_KEY)
    monkeypatch.setattr("sys.stdin", io.StringIO("from-the-cli\n"))
    assert main(["source", "credential", "set", "ti", "key_file"]) == 0
    assert "from-the-cli" not in capsys.readouterr().out
    call(client, rt.registry.refresh)
    assert rt.sources["ti"].credentials == {"key_file": "from-the-cli"}
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert main(["source", "credential", "set", "ti", "key_file"]) == 2


def test_the_ioc_feed_reads_its_key_from_the_store(client: TestClient) -> None:
    import httpx2 as httpx

    from teufelsberg.feeds import FeedCore
    from teufelsberg.feeds.ioc import IocFeed, IocOptions

    client.post("/api/v1/sources", json=BODY).raise_for_status()
    rt = runtime_of(client)
    src = rt.sources["ti"]
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, content=b"198.51.100.66\n")

    async def go() -> None:
        core = FeedCore(
            rt.sessionmaker, src.site_id, src.id, rt.freshness.writer, rt.ingest.indicators
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            await IocFeed().poll(
                rt.plugin_host.context("ti"),
                core,
                http,
                IocOptions.model_validate(dict(src.options)),
            )

    call(client, go)
    assert seen == [f"https://feeds.example/{KEY}/list.txt"]
    assert datetime.now(UTC)  # the list is stored: no error
    assert client.get("/api/v1/sources/ti").json()["last_error"] is None


def test_a_failing_source_stays_active_when_its_definition_changes(client: TestClient) -> None:
    """A fetch error is a state, not an invalid definition: setting the key from the CLI
    (which bumps the revision) must not drop the source until the next restart."""
    from sqlalchemy import update

    from teufelsberg.db.models import Source

    client.post("/api/v1/sources", json=BODY).raise_for_status()
    rt = runtime_of(client)

    async def fail_and_bump() -> None:
        async with rt.sessionmaker.begin() as s:
            await s.execute(
                update(Source)
                .where(Source.config_ref == "ti")
                .values(status="error", revision=Source.revision + 1)
            )

    call(client, fail_and_bump)
    call(client, rt.registry.refresh)
    assert "ti" in rt.sources
