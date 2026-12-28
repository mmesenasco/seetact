"""Second factor with an authenticator app (ADR 0063): RFC 6238 codes, enrolment from the
profile, the code at sign-in, recovery codes, the instance policy, an admin's reset."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.auth import second_factor, totp
from teufelsberg.config import AuthSettings, Settings
from teufelsberg.db.models import AuditEntry, User
from teufelsberg.vault import Vault

from .conftest import ADMIN_LOGIN, ADMIN_PASSWORD, csrf_header, login
from .ingest_support import call, runtime_of
from .test_site_access import PASSWORD, as_, person

RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # ASCII "12345678901234567890"


@pytest.mark.parametrize(
    ("at", "code"), [(59, "287082"), (1111111109, "081804"), (1234567890, "005924")]
)
def test_codes_follow_rfc_6238(at: int, code: str) -> None:
    assert totp.code_at(RFC_SECRET, totp.current_step(at)) == code


def test_a_code_matches_one_step_either_side_and_never_twice() -> None:
    secret = totp.new_secret()
    now = 1_800_000_000.0
    here = totp.current_step(now)
    for step in (here - 1, here, here + 1):
        assert totp.matching_step(secret, totp.code_at(secret, step), now=now) == step
    assert totp.matching_step(secret, totp.code_at(secret, here + 2), now=now) is None
    assert totp.matching_step(secret, totp.code_at(secret, here), after=here, now=now) is None
    assert totp.matching_step(secret, "12345", now=now) is None
    uri = totp.provisioning_uri(secret, "ana")
    assert uri.startswith("otpauth://totp/seetact%3Aana?secret=")
    assert "issuer=seetact" in uri


def test_secrets_are_sealed_and_follow_a_key_rotation() -> None:
    old, new = Vault(b"o" * 32), Vault(b"n" * 32)
    user = User(id="u1", login="ana", password_hash="!")
    user.totp_nonce, user.totp_ciphertext = second_factor.seal(old, "u1", "ABC")
    assert b"ABC" not in user.totp_ciphertext
    assert second_factor.unseal(old, user) == "ABC"
    assert second_factor.unseal(new, user) is None
    other = User(id="u2", login="bo", password_hash="!")
    other.totp_nonce, other.totp_ciphertext = user.totp_nonce, user.totp_ciphertext
    assert second_factor.unseal(old, other) is None  # bound to its user


@pytest.fixture
def c(two_sites: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(two_sites), client=("198.51.100.5", 1)) as client:
        yield client


def _secret(page: str) -> str:
    found = re.search(r'class="data totp-key">([A-Z2-7]+)<', page)
    assert found, "the key is shown as text"
    return found.group(1)


def _enrol(c: TestClient) -> tuple[str, list[str]]:
    page = c.get("/profile/second-factor").text
    assert "<svg" in page  # the QR image
    secret = _secret(page)
    wrong = c.post("/profile/second-factor", data={"code": "000000"})
    assert wrong.status_code == 422
    done = c.post(
        "/profile/second-factor",
        data={"code": totp.code_at(secret, totp.current_step())},
    )
    assert done.status_code == 200
    codes = re.findall(r"<li>([a-z2-7]{5}-[a-z2-7]{5})</li>", done.text)
    assert len(codes) == 10
    return secret, codes


def _password(c: TestClient, who: str, password: str = PASSWORD) -> str:
    c.cookies.clear()
    c.headers.pop("X-CSRF-Token", None)
    page = c.get("/login")
    assert page.status_code == 200
    r = c.post(
        "/login",
        data={"login": who, "password": password, "csrf_token": c.cookies.get("tb_login_csrf")},
        follow_redirects=False,
    )
    assert r.status_code == 303
    return str(r.headers["location"])


def _code(c: TestClient, code: str) -> int:
    page = c.get("/login/code").text
    token = re.search(r'name="csrf_token" value="([^"]+)"', page)
    assert token
    r = c.post(
        "/login/code", data={"code": code, "csrf_token": token.group(1)}, follow_redirects=False
    )
    return r.status_code


def _actions(c: TestClient) -> list[str]:
    rt = runtime_of(c)

    async def go() -> list[str]:
        async with rt.sessionmaker() as s:
            return [r.action for r in (await s.scalars(select(AuditEntry))).all()]

    return call(c, go)  # type: ignore[no-any-return]


def test_enrol_then_sign_in_with_a_code_or_a_recovery_code(c: TestClient) -> None:
    person(c, "ana", "viewer", site=None)
    as_(c, "ana")
    secret, codes = _enrol(c)
    me = c.get("/api/v1/me").json()
    assert me["second_factor"] is True
    assert me["recovery_codes_left"] == 10
    assert c.get("/profile/second-factor", follow_redirects=False).status_code == 303

    # the password alone opens nothing
    assert _password(c, "ana") == "/login/code"
    assert c.get("/api/v1/me").status_code == 401
    assert c.get("/", follow_redirects=False).status_code in (303, 307)
    assert _code(c, "000000") == 401
    step = totp.current_step()
    good = totp.code_at(secret, step + 1)  # the enrolment used this step or the one before
    assert _code(c, good) == 303
    assert c.get("/api/v1/me").status_code == 200

    # the same code never works twice
    _password(c, "ana")
    assert _code(c, good) == 401
    # a recovery code works once
    assert _code(c, codes[0].upper()) == 303
    assert c.get("/api/v1/me").json()["recovery_codes_left"] == 9
    _password(c, "ana")
    assert _code(c, codes[0]) == 401
    actions = _actions(c)
    assert "user.second_factor_enabled" in actions
    assert "auth.second_factor_failed" in actions


def test_wrong_codes_count_towards_the_sign_in_limit(c: TestClient) -> None:
    person(c, "ana", "viewer", site=None)
    as_(c, "ana")
    _enrol(c)
    _password(c, "ana")
    limit = AuthSettings().login_max_failures_per_account
    for _ in range(limit):
        assert _code(c, "000000") == 401
    assert _code(c, "000000") == 303  # refused: back to the sign-in page
    assert c.get("/login/code", follow_redirects=False).status_code == 303


def test_turning_it_off_and_new_codes_need_a_code(c: TestClient) -> None:
    person(c, "ana", "viewer", site=None)
    as_(c, "ana")
    secret, _codes = _enrol(c)
    assert c.post("/profile/second-factor/codes", data={"code": "000000"}).status_code == 422
    fresh = c.post(
        "/profile/second-factor/codes",
        data={"code": totp.code_at(secret, totp.current_step() + 1)},
    )
    assert fresh.status_code == 200
    assert "Your recovery codes" in fresh.text
    assert c.post("/profile/second-factor/remove", data={"code": "000000"}).status_code == 422
    # the app's codes up to step + 1 are used: a recovery code turns it off
    renewed = re.findall(r"<li>([a-z2-7]{5}-[a-z2-7]{5})</li>", fresh.text)
    off = c.post("/profile/second-factor/remove", data={"code": renewed[0]}, follow_redirects=False)
    assert off.status_code == 303
    assert c.get("/api/v1/me").json()["second_factor"] is False
    assert _password(c, "ana") == "/"


@pytest.fixture
def strict(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    settings = make_settings(
        auth=AuthSettings(cookie_secure=False, second_factor_required="admins")
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as client:
        yield client


def test_a_required_second_factor_is_set_up_right_after_the_password(
    strict: TestClient,
) -> None:
    c = strict
    person(c, "vic", "viewer", site=None)
    assert _password(c, "vic") == "/"  # not an admin: not required
    assert _password(c, ADMIN_LOGIN, ADMIN_PASSWORD) == "/login/enrol"
    assert c.get("/api/v1/me").status_code == 401
    page = c.get("/login/enrol").text
    secret = _secret(page)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page)
    assert token
    wrong = c.post("/login/enrol", data={"code": "000000", "csrf_token": token.group(1)})
    assert wrong.status_code == 401
    assert _secret(wrong.text) == secret  # the same key while it waits
    done = c.post(
        "/login/enrol",
        data={"code": totp.code_at(secret, totp.current_step()), "csrf_token": token.group(1)},
    )
    assert done.status_code == 200
    assert len(re.findall(r"<li>[a-z2-7]{5}-[a-z2-7]{5}</li>", done.text)) == 10
    me = c.get("/api/v1/me").json()
    assert me["second_factor"] is True
    assert me["second_factor_required"] is True
    c.headers.update(csrf_header(c))
    refused = c.post(
        "/profile/second-factor/remove",
        data={"code": totp.code_at(secret, totp.current_step() + 1)},
    )
    assert refused.status_code == 409


def test_an_admin_resets_another_persons_second_factor(c: TestClient) -> None:
    person(c, "ana", "viewer", site=None)
    as_(c, "ana")
    _enrol(c)
    c.cookies.clear()
    c.headers.pop("X-CSRF-Token", None)
    assert login(c) == 303
    c.headers.update(csrf_header(c))
    ana = next(u for u in c.get("/api/v1/users").json() if u["login"] == "ana")
    assert ana["second_factor"] is True
    me = next(u for u in c.get("/api/v1/users").json() if u["login"] == ADMIN_LOGIN)
    assert c.delete(f"/api/v1/users/{me['id']}/second-factor").status_code == 409
    page = c.get(f"/settings/users/{ana['id']}").text
    assert f"/settings/users/{ana['id']}/second-factor/reset" in page
    r = c.post(f"/settings/users/{ana['id']}/second-factor/reset", follow_redirects=False)
    assert r.status_code == 303
    assert c.get(f"/api/v1/users/{ana['id']}").json()["second_factor"] is False
    assert "user.second_factor_reset" in _actions(c)
    assert _password(c, "ana") == "/"


def test_no_secret_or_code_enters_the_evidence(c: TestClient) -> None:
    person(c, "ana", "viewer", site=None)
    as_(c, "ana")
    secret, codes = _enrol(c)
    rt = runtime_of(c)

    async def everything() -> str:
        async with rt.sessionmaker() as s:
            return " ".join(str(r.details) for r in (await s.scalars(select(AuditEntry))).all())

    text = call(c, everything)
    assert secret not in text
    assert not any(code in text for code in codes)
