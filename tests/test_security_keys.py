"""Security keys as a second factor (ADR 0066), with a software authenticator that signs
like a real key: a P-256 key pair, "none" attestation, a counter."""

from __future__ import annotations

import hashlib
import json
import struct
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import cbor2
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import select, update
from starlette.testclient import TestClient
from webauthn.helpers import bytes_to_base64url

from teufelsberg.app import create_app
from teufelsberg.auth import second_factor
from teufelsberg.config import Settings
from teufelsberg.db.models import SecurityKey, User, UserSession

from .conftest import ADMIN_LOGIN, csrf_header, login
from .ingest_support import call, runtime_of
from .test_self_signals import _events, _run

ORIGIN = "https://seetact.example.com"
RP_ID = "seetact.example.com"


class SoftKey:
    """A security key in software: what a browser would pass on, signed for ``origin``."""

    def __init__(self, origin: str = ORIGIN, rp_id: str = RP_ID) -> None:
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = hashlib.sha256(str(id(self)).encode()).digest()[:16]
        self.origin, self.rp_id = origin, rp_id
        self.count = 0

    def _cose(self) -> bytes:
        nums = self.private.public_key().public_numbers()
        return cbor2.dumps(
            {1: 2, 3: -7, -1: 1, -2: nums.x.to_bytes(32, "big"), -3: nums.y.to_bytes(32, "big")}
        )

    def _client_data(self, kind: str, challenge: str) -> bytes:
        return json.dumps(
            {"type": kind, "challenge": challenge, "origin": self.origin, "crossOrigin": False}
        ).encode()

    def create(self, options: dict[str, Any]) -> str:
        client = self._client_data("webauthn.create", options["challenge"])
        auth = (
            hashlib.sha256(self.rp_id.encode()).digest()
            + bytes([0x41])  # user present, attested credential data
            + struct.pack(">I", self.count)
            + bytes(16)
            + struct.pack(">H", len(self.credential_id))
            + self.credential_id
            + self._cose()
        )
        attestation = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth})
        cid = bytes_to_base64url(self.credential_id)
        return json.dumps(
            {
                "id": cid,
                "rawId": cid,
                "type": "public-key",
                "response": {
                    "clientDataJSON": bytes_to_base64url(client),
                    "attestationObject": bytes_to_base64url(attestation),
                    "transports": ["usb"],
                },
                "clientExtensionResults": {},
            }
        )

    def get(self, options: dict[str, Any], *, count: int | None = None) -> str:
        self.count = self.count + 1 if count is None else count
        client = self._client_data("webauthn.get", options["challenge"])
        auth = (
            hashlib.sha256(self.rp_id.encode()).digest()
            + bytes([0x01])
            + struct.pack(">I", self.count)
        )
        signature = self.private.sign(
            auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256())
        )
        cid = bytes_to_base64url(self.credential_id)
        return json.dumps(
            {
                "id": cid,
                "rawId": cid,
                "type": "public-key",
                "response": {
                    "clientDataJSON": bytes_to_base64url(client),
                    "authenticatorData": bytes_to_base64url(auth),
                    "signature": bytes_to_base64url(signature),
                    "userHandle": None,
                },
                "clientExtensionResults": {},
            }
        )


@pytest.fixture
def keyed(make_settings: Callable[..., Settings]) -> Callable[..., TestClient]:
    clients: list[TestClient] = []

    def _make(**auth: Any) -> TestClient:
        settings = make_settings(
            server={"public_url": ORIGIN},
            auth={"cookie_secure": False, **auth},
        )
        client = TestClient(create_app(settings), client=("192.0.2.10", 1))
        client.__enter__()
        clients.append(client)
        return client

    yield _make  # type: ignore[misc]
    for client in clients:
        client.__exit__(None, None, None)


def _meta_csrf(text: str) -> dict[str, str]:
    marker = 'name="csrf-token" content="'
    start = text.index(marker) + len(marker)
    return {"X-CSRF-Token": text[start : text.index('"', start)]}


def _add_key(client: TestClient, key: SoftKey, name: str = "blue key") -> dict[str, Any]:
    headers = csrf_header(client)
    options = client.post("/api/v1/me/security-keys/options", headers=headers)
    assert options.status_code == 200, options.text
    r = client.post(
        "/api/v1/me/security-keys",
        json={"name": name, "credential": key.create(options.json())},
        headers=headers,
    )
    assert r.status_code == 201, r.text
    return r.json()  # type: ignore[no-any-return]


def _sign_out(client: TestClient) -> None:
    client.cookies.clear()


def _key_sign_in(client: TestClient, key: SoftKey, **kw: Any) -> int:
    assert login(client) == 303
    page = client.get("/login/code")
    assert "Use my security key" in page.text
    headers = _meta_csrf(page.text)
    options = client.post("/login/key/options", headers=headers).json()
    r = client.post("/login/key", json={"credential": key.get(options, **kw)}, headers=headers)
    return r.status_code


# --- adding and signing in ---------------------------------------------------------------


def test_add_a_key_then_sign_in_with_it(keyed: Callable[..., TestClient]) -> None:
    client = keyed()
    login(client)
    key = SoftKey()
    added = _add_key(client, key)
    assert len(added["codes"]) == 10  # no second factor before: recovery codes, once
    me = client.get("/api/v1/me").json()
    assert [k["name"] for k in me["security_keys"]] == ["blue key"]
    _sign_out(client)
    assert _key_sign_in(client, key) == 200
    assert client.get("/api/v1/me").status_code == 200
    _run(client)
    assert all(e[1] != "seetact.second_factor.removed" for e in _events(client))


def test_a_password_alone_no_longer_opens_the_account(keyed: Callable[..., TestClient]) -> None:
    client = keyed()
    login(client)
    _add_key(client, SoftKey())
    _sign_out(client)
    assert login(client) == 303
    assert client.get("/api/v1/me").status_code == 401  # the second step is pending


def test_wrong_origin_replay_counter_and_another_key_are_refused(
    keyed: Callable[..., TestClient],
) -> None:
    client = keyed()
    login(client)
    key = SoftKey()
    _add_key(client, key)
    _sign_out(client)
    assert _key_sign_in(client, key) == 200  # count 1
    _sign_out(client)
    phished = SoftKey(origin="https://seetact-login.example.net")
    phished.private, phished.credential_id = key.private, key.credential_id
    assert _key_sign_in(client, phished) == 401  # a look-alike site cannot use the key
    _sign_out(client)
    assert _key_sign_in(client, key, count=1) == 401  # the counter went back: a clone
    _sign_out(client)
    assert _key_sign_in(client, SoftKey()) == 401  # not one of this person's keys
    _sign_out(client)
    # a challenge answers once
    assert login(client) == 303
    page = client.get("/login/code")
    headers = _meta_csrf(page.text)
    options = client.post("/login/key/options", headers=headers).json()
    answer = key.get(options)
    assert (
        client.post("/login/key", json={"credential": answer}, headers=headers).status_code == 200
    )
    _sign_out(client)
    assert login(client) == 303
    headers = _meta_csrf(client.get("/login/code").text)
    assert (
        client.post("/login/key", json={"credential": answer}, headers=headers).status_code == 401
    )


def test_an_expired_challenge_is_refused(keyed: Callable[..., TestClient]) -> None:
    client = keyed()
    login(client)
    key = SoftKey()
    _add_key(client, key)
    _sign_out(client)
    assert login(client) == 303
    headers = _meta_csrf(client.get("/login/code").text)
    options = client.post("/login/key/options", headers=headers).json()

    async def age() -> None:
        async with runtime_of(client).sessionmaker.begin() as s:
            await s.execute(
                update(UserSession).values(
                    key_challenge_at=datetime.now(UTC) - timedelta(minutes=3)
                )
            )

    call(client, age)
    r = client.post("/login/key", json={"credential": key.get(options)}, headers=headers)
    assert r.status_code == 401


def test_the_key_endpoints_want_the_csrf_token(keyed: Callable[..., TestClient]) -> None:
    client = keyed()
    login(client)
    assert client.post("/api/v1/me/security-keys/options").status_code == 403
    _add_key(client, SoftKey())
    _sign_out(client)
    login(client)
    assert client.post("/login/key/options").status_code == 403


# --- a key required ----------------------------------------------------------------------


def test_a_required_key_is_added_at_sign_in(keyed: Callable[..., TestClient]) -> None:
    client = keyed(security_key_required="admins")
    assert login(client) == 303
    page = client.get("/login/enrol")
    assert "Add the key and sign in" in page.text
    headers = _meta_csrf(page.text)
    key = SoftKey()
    options = client.post("/login/enrol-key/options", headers=headers).json()
    r = client.post(
        "/login/enrol-key", json={"credential": key.create(options), "name": "k"}, headers=headers
    )
    assert r.status_code == 200, r.text
    assert len(r.json()["codes"]) == 10
    assert client.get("/api/v1/me").json()["security_key_required"] is True


def test_with_a_required_key_an_app_code_is_not_enough(keyed: Callable[..., TestClient]) -> None:
    from teufelsberg.auth import totp

    client = keyed(security_key_required="everyone")
    rt = runtime_of(client)

    async def setup() -> tuple[str, list[str]]:
        async with rt.sessionmaker() as s:
            uid = str(await s.scalar(select(User.id).where(User.login == ADMIN_LOGIN)))
        secret = await second_factor.start_enrolment(rt.writer, uid)
        codes = await second_factor.confirm_enrolment(
            rt.writer, uid, totp.code_at(secret, totp.current_step())
        )
        return secret, codes

    secret, codes = call(client, setup)
    key = SoftKey()
    # a key is required and there is none: the sign-in asks for one first
    assert login(client) == 303
    headers = _meta_csrf(client.get("/login/enrol").text)
    options = client.post("/login/enrol-key/options", headers=headers).json()
    client.post("/login/enrol-key", json={"credential": key.create(options)}, headers=headers)
    _sign_out(client)
    assert login(client) == 303
    page = client.get("/login/code")
    r = client.post(
        "/login/code",
        data={
            "code": totp.code_at(secret, totp.current_step() + 1),
            "csrf_token": _meta_csrf(page.text)["X-CSRF-Token"],
        },
        follow_redirects=False,
    )
    assert r.status_code == 401
    assert "use a recovery code" in r.text
    r = client.post(
        "/login/code",
        data={"code": codes[0], "csrf_token": _meta_csrf(page.text)["X-CSRF-Token"]},
        follow_redirects=False,
    )
    assert r.status_code == 303  # a lost key: a recovery code still opens the account


def test_the_last_required_key_cannot_be_removed(keyed: Callable[..., TestClient]) -> None:
    client = keyed(security_key_required="everyone")
    assert login(client) == 303
    headers = _meta_csrf(client.get("/login/enrol").text)
    key = SoftKey()
    options = client.post("/login/enrol-key/options", headers=headers).json()
    client.post("/login/enrol-key", json={"credential": key.create(options)}, headers=headers)
    (only,) = client.get("/api/v1/me/security-keys").json()
    r = client.delete(f"/api/v1/me/security-keys/{only['id']}", headers=csrf_header(client))
    assert r.status_code == 409
    _add_key(client, SoftKey(), name="spare")
    r = client.delete(f"/api/v1/me/security-keys/{only['id']}", headers=csrf_header(client))
    assert r.status_code == 204


# --- removing, resets, events ------------------------------------------------------------


def test_removing_a_key_is_reported(keyed: Callable[..., TestClient]) -> None:
    client = keyed()
    login(client)
    _add_key(client, SoftKey())
    (k,) = client.get("/api/v1/me/security-keys").json()
    r = client.post(
        f"/profile/security-keys/{k['id']}/remove",
        data={"csrf_token": csrf_header(client)["X-CSRF-Token"]},
        follow_redirects=False,
    )
    assert r.status_code == 303
    _run(client)
    assert "seetact.second_factor.removed" in {e[1] for e in _events(client)}


def test_an_admin_reset_removes_the_keys(keyed: Callable[..., TestClient]) -> None:
    client = keyed()
    login(client)
    _add_key(client, SoftKey())
    rt = runtime_of(client)

    async def reset() -> int:
        async with rt.sessionmaker() as s:
            uid = str(await s.scalar(select(User.id).where(User.login == ADMIN_LOGIN)))
        await second_factor.remove(rt.writer, uid, "someone-else")
        async with rt.sessionmaker() as s:
            return len((await s.scalars(select(SecurityKey))).all())

    assert call(client, reset) == 0
    _run(client)
    assert "seetact.second_factor.removed" in {e[1] for e in _events(client)}


def test_without_a_public_address_there_are_no_keys(make_settings: Callable[..., Settings]) -> None:
    with TestClient(create_app(make_settings())) as client:
        login(client)
        page = client.get("/profile").text
        assert "Security keys need seetact's public address" in page
        r = client.post("/api/v1/me/security-keys/options", headers=csrf_header(client))
        assert r.status_code == 409


def test_an_api_token_cannot_add_a_key(keyed: Callable[..., TestClient]) -> None:
    client = keyed()
    login(client)
    r = client.post(
        "/api/v1/tokens", json={"name": "t", "scopes": ["read"]}, headers=csrf_header(client)
    )
    raw = r.json()["token"]
    _sign_out(client)
    r = client.post("/api/v1/me/security-keys/options", headers={"Authorization": f"Bearer {raw}"})
    assert r.status_code == 403
