"""Displays paired with a code (ADR 0041): pairing, the `display` scope, revocation, audit."""

from __future__ import annotations

import io
import os
import re
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import select, update
from starlette.testclient import TestClient

from teufelsberg import display
from teufelsberg.__main__ import main
from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry, Display, DisplayPairing

from .conftest import VAULT_KEY, csrf_header, login
from .ingest_support import call, runtime_of

SCREEN_IP = "198.51.100.5"


@pytest.fixture
def client(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    """An anonymous browser (the screen); admin calls go through ``admin`` headers."""
    with TestClient(
        create_app(make_settings(sites=[{"name": "default"}, {"name": "branch"}])),
        client=(SCREEN_IP, 1),
    ) as c:
        login(c)
        c.headers.update(csrf_header(c))
        token = c.post("/api/v1/tokens", json={"name": "adm", "scopes": ["admin"]}).json()
        c.cookies.clear()
        c.headers.pop("X-CSRF-Token")
        c.admin = {"Authorization": f"Bearer {token['token']}"}  # type: ignore[attr-defined]
        yield c


def _admin(c: TestClient) -> dict[str, str]:
    return c.admin  # type: ignore[attr-defined,no-any-return]


def _code(c: TestClient) -> str:
    r = c.post("/display/pair")
    assert r.status_code == 200
    m = re.search(r'data-code="([A-Z0-9]{4}-[A-Z0-9]{4})"', r.text)
    assert m, r.text
    return m.group(1)


def _pair(c: TestClient, name: str = "wall-1", site: str = "default") -> str:
    code = _code(c)
    r = c.post(
        "/api/v1/displays/pair",
        json={"code": code, "name": name, "site": site},
        headers=_admin(c),
    )
    assert r.status_code == 201, r.text
    claimed = c.get("/display/pair")
    assert claimed.headers.get("HX-Redirect") == "/display"
    raw = c.cookies.get(display.DISPLAY_COOKIE)
    assert raw
    return raw


def _audit(c: TestClient, prefix: str) -> list[AuditEntry]:
    rt = runtime_of(c)

    async def go() -> list[AuditEntry]:
        async with rt.sessionmaker() as s:
            rows = await s.scalars(select(AuditEntry).where(AuditEntry.action.startswith(prefix)))
            return list(rows)

    return list(call(c, go))


# --- pure ------------------------------------------------------------------------------


def test_codes_are_readable_and_normalized() -> None:
    code = display.new_code()
    assert re.fullmatch(r"[A-Z0-9]{4}-[A-Z0-9]{4}", code)
    assert not set(code.replace("-", "")) & set("01IOL")
    assert display.normalize_code(" ab cd-efgh ") == "ABCDEFGH"
    assert display.normalize_code(code.lower()) == code.replace("-", "")


# --- pairing ---------------------------------------------------------------------------


def test_an_unpaired_screen_is_asked_to_pair(client: TestClient) -> None:
    page = client.get("/display")
    assert page.status_code == 200
    assert 'hx-post="/display/pair"' in page.text
    assert "sidebar" not in page.text


def test_the_full_pairing_gives_the_screen_a_display(client: TestClient) -> None:
    _pair(client)
    page = client.get("/display")
    assert page.status_code == 200
    assert "wall-1" in page.text
    assert 'id="live"' in page.text
    assert client.get("/display/data/summary").status_code == 200
    listed = client.get("/api/v1/displays", headers=_admin(client)).json()
    assert [(d["name"], d["site"], d["revoked_at"]) for d in listed] == [
        ("wall-1", "default", None)
    ]
    assert listed[0]["last_used_at"] is not None


def test_the_screen_waits_until_an_admin_confirms(client: TestClient) -> None:
    _code(client)
    r = client.get("/display/pair")
    assert r.status_code == 200
    assert "HX-Redirect" not in r.headers
    assert client.cookies.get(display.DISPLAY_COOKIE) is None


def test_the_code_alone_is_not_enough(client: TestClient) -> None:
    code = _code(client)
    client.cookies.clear()  # another browser that only saw the code
    client.post(
        "/api/v1/displays/pair",
        json={"code": code, "name": "wall-1", "site": "default"},
        headers=_admin(client),
    ).raise_for_status()
    r = client.get("/display/pair")
    assert r.headers.get("HX-Redirect") == "/display"  # starts over, with no display
    assert client.cookies.get(display.DISPLAY_COOKIE) is None


def test_expired_and_used_codes_are_refused(client: TestClient) -> None:
    code = _code(client)
    rt = runtime_of(client)

    async def expire() -> None:
        async with rt.sessionmaker.begin() as s:
            await s.execute(
                update(DisplayPairing).values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
            )

    call(client, expire)
    body = {"code": code, "name": "wall-1", "site": "default"}
    r = client.post("/api/v1/displays/pair", json=body, headers=_admin(client))
    assert r.status_code == 404
    client.cookies.clear()
    _pair(client)
    used = client.post("/api/v1/displays/pair", json=body, headers=_admin(client))
    assert used.status_code == 404


def test_names_are_unique_among_active_displays(client: TestClient) -> None:
    _pair(client)
    client.cookies.clear()
    code = _code(client)
    r = client.post(
        "/api/v1/displays/pair",
        json={"code": code, "name": "wall-1", "site": "branch"},
        headers=_admin(client),
    )
    assert r.status_code == 409
    unknown = client.post(
        "/api/v1/displays/pair",
        json={"code": code, "name": "wall-2", "site": "nowhere"},
        headers=_admin(client),
    )
    assert unknown.status_code == 404


def test_pairing_is_rate_limited_per_address(client: TestClient) -> None:
    for _ in range(display.MAX_PER_ADDRESS):
        assert client.post("/display/pair").status_code == 200
    refused = client.post("/display/pair")
    assert refused.status_code == 429
    assert len(_audit(client, "display.pairing_refused")) == 1
    client.post("/display/pair")
    assert len(_audit(client, "display.pairing_refused")) == 1  # aggregated, not one per try


def test_pending_pairings_are_capped(client: TestClient) -> None:
    rt = runtime_of(client)

    async def flood() -> list[bool]:
        out = []
        for i in range(display.MAX_PENDING + 1):
            try:
                await display.start_pairing(rt, f"203.0.113.{i}", "test")
                out.append(True)
            except display.PairingRefused:
                out.append(False)
        return out

    results = call(client, flood)
    assert results.count(True) == display.MAX_PENDING
    assert results[-1] is False


# --- scope -----------------------------------------------------------------------------


def test_a_display_reaches_nothing_else(client: TestClient) -> None:
    raw = _pair(client)
    client.cookies.clear()
    cookie = {"Cookie": f"{display.DISPLAY_COOKIE}={raw}"}
    assert client.get("/api/v1/events", headers=cookie).status_code == 403
    assert client.get("/api/v1/displays", headers=cookie).status_code == 403
    denied = _audit(client, "auth.scope_denied")
    assert denied
    assert denied[-1].details["via"] == "display"


def test_signed_in_readers_open_the_display_but_not_its_settings(client: TestClient) -> None:
    token = client.post(
        "/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}, headers=_admin(client)
    ).json()["token"]
    ro = {"Authorization": f"Bearer {token}"}
    page = client.get("/display", headers=ro)
    assert page.status_code == 200
    assert 'data-site="branch"' in page.text
    assert client.get("/settings/displays", headers=ro).status_code == 403
    assert client.get("/api/v1/displays", headers=ro).status_code == 403


def test_display_tokens_cannot_be_made_by_hand(client: TestClient) -> None:
    r = client.post(
        "/api/v1/tokens", json={"name": "x", "scopes": ["display"]}, headers=_admin(client)
    )
    assert r.status_code == 422


# --- revocation and audit --------------------------------------------------------------


def test_a_revoked_screen_goes_back_to_pairing(client: TestClient) -> None:
    _pair(client)
    r = client.delete("/api/v1/displays/wall-1", headers=_admin(client))
    assert r.status_code == 204
    assert client.get("/display/data/summary").status_code == 401  # the page goes to pairing
    assert 'hx-post="/display/pair"' in client.get("/display").text
    listed = client.get("/api/v1/displays", headers=_admin(client)).json()
    assert listed[0]["revoked_at"] is not None
    assert client.delete("/api/v1/displays/wall-1", headers=_admin(client)).status_code == 404


def test_audit_holds_addresses_only_as_tokens(client: TestClient) -> None:
    _pair(client)
    client.delete("/api/v1/displays/wall-1", headers=_admin(client)).raise_for_status()
    entries = _audit(client, "display.")
    assert {e.action for e in entries} >= {"display.paired", "display.revoked"}
    for e in entries:
        assert SCREEN_IP not in str(e.details)
    paired = next(e for e in entries if e.action == "display.paired")
    assert paired.details["name"] == "wall-1"


def test_a_new_address_is_audited_once(client: TestClient) -> None:
    raw = _pair(client)
    rt = runtime_of(client)

    async def move() -> None:
        async with rt.sessionmaker.begin() as s:
            await s.execute(update(Display).values(last_ip_key="elsewhere"))

    call(client, move)
    client.get("/display/data/feed")
    client.get("/display/data/feed")
    moved = _audit(client, "display.address_changed")
    assert len(moved) == 1
    assert SCREEN_IP not in str(moved[0].details)
    assert raw


def test_expired_pairings_are_deleted(client: TestClient) -> None:
    _code(client)
    rt = runtime_of(client)

    async def age_and_count() -> int:
        async with rt.sessionmaker.begin() as s:
            await s.execute(
                update(DisplayPairing).values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
            )
        await display.purge(rt)
        async with rt.sessionmaker() as s:
            return len(list(await s.scalars(select(DisplayPairing))))

    assert call(client, age_and_count) == 0


# --- Settings page and CLI -------------------------------------------------------------


def test_the_settings_page_confirms_with_the_screen_details(client: TestClient) -> None:
    code = _code(client)
    claim = client.cookies.get(display.CLAIM_COOKIE)
    client.cookies.clear()
    login(client)
    csrf = csrf_header(client)["X-CSRF-Token"]
    page = client.get("/settings/displays")
    assert page.status_code == 200
    check = client.post("/settings/displays/check", data={"csrf_token": csrf, "code": code})
    assert check.status_code == 200
    assert SCREEN_IP in check.text  # the admin recognises the screen
    done = client.post(
        "/settings/displays/pair",
        data={"csrf_token": csrf, "code": code, "name": "wall-1", "site": "default"},
        follow_redirects=False,
    )
    assert done.status_code == 303
    assert "waiting for the screen to pick it up" in client.get("/settings/displays").text
    assert 'href="/settings/displays"' in client.get("/").text  # in the sidebar, for admins
    client.cookies.set(display.CLAIM_COOKIE, claim or "", path="/display")
    assert client.get("/display/pair").headers.get("HX-Redirect") == "/display"


def test_cli_lists_and_revokes(
    client: TestClient,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _pair(client)
    rt = runtime_of(client)
    for var in list(os.environ):
        if var.startswith("TEUFELSBERG_"):
            monkeypatch.delenv(var)
    cfg = tmp_path / "cli.yaml"
    cfg.write_text("sites:\n  - name: default\n  - name: branch\n", encoding="utf-8")
    monkeypatch.setenv("TEUFELSBERG_CONFIG", str(cfg))
    monkeypatch.setenv("TEUFELSBERG_DATA_DIR", str(rt.settings.data_dir))
    monkeypatch.setenv("TEUFELSBERG_DATABASE__URL", rt.settings.database_url)
    monkeypatch.setenv("TEUFELSBERG_SECRETS__VAULT_KEY", VAULT_KEY)
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert main(["display", "list"]) == 0
    assert "wall-1" in capsys.readouterr().out
    assert main(["display", "revoke", "wall-1"]) == 0
    assert main(["display", "revoke", "wall-1"]) == 1
    assert client.get("/display/data/summary").status_code == 401


def test_the_displays_page_explains_how_to_pair(client: TestClient) -> None:
    login(client)
    page = client.get("/settings/displays").text
    assert '<ol class="steps">' in page
    assert "http://testserver/display" in page  # the address to open on the screen
    assert "private window" in page


# --- the picture each screen shows: the map or the polar picture (UI review, Dec 2026) -----


def test_each_screen_chooses_its_picture(client: TestClient) -> None:
    _pair(client)
    assert 'data-picture="map"' in client.get("/display").text  # the default
    listed = client.get("/api/v1/displays", headers=_admin(client)).json()
    assert listed[0]["picture"] == "map"
    r = client.patch("/api/v1/displays/wall-1", json={"picture": "polar"}, headers=_admin(client))
    assert r.status_code == 200, r.text
    assert r.json() == {"name": "wall-1", "picture": "polar"}
    assert 'data-picture="polar"' in client.get("/display").text
    # a screen already showing learns of the change from its next summary
    assert client.get("/display/data/summary").json()["picture"] == "polar"
    changed = _audit(client, "display.picture")
    assert [e.details["new"] for e in changed] == ["polar"]
    # the same value again changes nothing and writes no audit entry
    client.patch("/api/v1/displays/wall-1", json={"picture": "polar"}, headers=_admin(client))
    assert len(_audit(client, "display.picture")) == 1


def test_a_picture_must_be_one_the_display_knows(client: TestClient) -> None:
    _pair(client)
    bad = client.patch("/api/v1/displays/wall-1", json={"picture": "globe"}, headers=_admin(client))
    assert bad.status_code == 422
    missing = client.patch(
        "/api/v1/displays/nobody", json={"picture": "polar"}, headers=_admin(client)
    )
    assert missing.status_code == 404
    # a screen cannot change its own picture
    assert client.patch("/api/v1/displays/wall-1", json={"picture": "polar"}).status_code in (
        401,
        403,
    )


def test_readers_can_preview_the_polar_picture(client: TestClient) -> None:
    login(client)
    assert 'data-picture="map"' in client.get("/display").text
    assert 'data-picture="polar"' in client.get("/display?picture=polar").text
    assert 'data-picture="map"' in client.get("/display?picture=globe").text


def test_the_settings_page_sets_a_screens_picture(client: TestClient) -> None:
    _pair(client)
    client.cookies.clear()
    login(client)
    csrf = csrf_header(client)["X-CSRF-Token"]
    page = client.get("/settings/displays").text
    assert 'name="picture"' in page
    done = client.post(
        "/settings/displays/wall-1/picture",
        data={"csrf_token": csrf, "picture": "polar"},
        follow_redirects=False,
    )
    assert done.status_code == 303
    listed = client.get("/api/v1/displays", headers=_admin(client)).json()
    assert listed[0]["picture"] == "polar"
