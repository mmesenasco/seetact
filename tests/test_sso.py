"""Single sign-on with OpenID Connect (ADR 0063, points 2 and 3), against a fake provider
with its own keys: the ID token checks, linking one's own account, people created from
groups, Settings, Access."""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterator
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx2 as httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.auth.oidc import Client, OidcError, b64url
from teufelsberg.config import AuthSettings, OidcSettings, Settings
from teufelsberg.db.models import AuditEntry, SsoProvider, User

from .conftest import ADMIN_LOGIN, csrf_header, login
from .ingest_support import call, runtime_of
from .test_site_access import as_, person

ISSUER = "https://idp.example.org/realms/acme"
CLIENT_ID = "seetact"


class FakeProvider:
    """Discovery, keys and a token endpoint; signs what the test asks for."""

    def __init__(self) -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.ec_key = ec.generate_private_key(ec.SECP256R1())
        self.claims: dict[str, Any] = {}
        self.alg = "RS256"
        self.kid = "k1"
        self.token_requests: list[httpx.Request] = []

    def jwks(self) -> dict[str, Any]:
        pub = self.key.public_key().public_numbers()
        ecp = self.ec_key.public_key().public_numbers()

        def b(n: int, size: int | None = None) -> str:
            return b64url(n.to_bytes(size or (n.bit_length() + 7) // 8, "big"))

        return {
            "keys": [
                {"kty": "RSA", "kid": "k1", "n": b(pub.n), "e": b(pub.e), "alg": "RS256"},
                {"kty": "EC", "kid": "e1", "crv": "P-256", "x": b(ecp.x, 32), "y": b(ecp.y, 32)},
            ]
        }

    def sign(self, claims: dict[str, Any], alg: str | None = None, kid: str | None = None) -> str:
        alg = alg or self.alg
        header = b64url(json.dumps({"alg": alg, "kid": kid or self.kid}).encode())
        body = b64url(json.dumps(claims).encode())
        signed = f"{header}.{body}".encode()
        if alg == "RS256":
            sig = self.key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
        elif alg == "PS256":
            sig = self.key.sign(
                signed,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                hashes.SHA256(),
            )
        elif alg == "ES256":
            r, s = decode_dss_signature(self.ec_key.sign(signed, ec.ECDSA(hashes.SHA256())))
            sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        else:
            sig = b""
        return f"{header}.{body}.{b64url(sig)}"

    def claims_for(self, nonce: str, **extra: Any) -> dict[str, Any]:
        now = int(time.time())
        return {
            "iss": ISSUER,
            "aud": CLIENT_ID,
            "sub": "user-123",
            "exp": now + 300,
            "iat": now,
            "nonce": nonce,
            **extra,
        }

    def handler(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == f"{ISSUER}/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": ISSUER,
                    "authorization_endpoint": f"{ISSUER}/auth",
                    "token_endpoint": f"{ISSUER}/token",
                    "jwks_uri": f"{ISSUER}/certs",
                    "token_endpoint_auth_methods_supported": ["client_secret_basic"],
                },
            )
        if url == f"{ISSUER}/certs":
            return httpx.Response(200, json=self.jwks())
        if url == f"{ISSUER}/token":
            self.token_requests.append(request)
            return httpx.Response(200, json={"id_token": self.sign(self.claims)})
        return httpx.Response(404)

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)


# --- the ID token checks ---------------------------------------------------------------


def _client(fake: FakeProvider) -> Client:
    return Client(ISSUER, CLIENT_ID, "a secret", fake.transport())


async def test_a_good_token_passes_in_each_algorithm() -> None:
    fake = FakeProvider()
    client = _client(fake)
    for alg, kid in (("RS256", "k1"), ("PS256", "k1"), ("ES256", "e1")):
        claims = await client.verify(fake.sign(fake.claims_for("n1"), alg, kid), "n1")
        assert claims["sub"] == "user-123"


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"aud": "someone-else"}, "wrong_audience"),
        ({"aud": [CLIENT_ID, "other"]}, "wrong_audience"),
        ({"iss": "https://evil.example.org"}, "wrong_issuer"),
        ({"exp": 1000}, "expired"),
        ({"iat": int(time.time()) + 3600}, "not_yet_valid"),
        ({"nonce": "another"}, "wrong_nonce"),
        ({"sub": ""}, "no_subject"),
    ],
)
async def test_wrong_claims_are_refused(change: dict[str, Any], code: str) -> None:
    fake = FakeProvider()
    with pytest.raises(OidcError) as err:
        await _client(fake).verify(fake.sign({**fake.claims_for("n1"), **change}), "n1")
    assert err.value.code == code


@pytest.mark.parametrize("alg", ["none", "HS256"])
async def test_unsafe_algorithms_are_refused(alg: str) -> None:
    fake = FakeProvider()
    with pytest.raises(OidcError) as err:
        await _client(fake).verify(fake.sign(fake.claims_for("n1"), alg), "n1")
    assert err.value.code == "bad_algorithm"


async def test_a_forged_signature_or_unknown_key_is_refused() -> None:
    fake = FakeProvider()
    good = fake.sign(fake.claims_for("n1"))
    head, body, _sig = good.split(".")
    other = FakeProvider().sign(fake.claims_for("n1")).split(".")[2]
    with pytest.raises(OidcError) as err:
        await _client(fake).verify(f"{head}.{body}.{other}", "n1")
    assert err.value.code == "bad_signature"
    with pytest.raises(OidcError) as err:
        await _client(fake).verify(fake.sign(fake.claims_for("n1"), kid="nope"), "n1")
    assert err.value.code == "unknown_key"


async def test_discovery_for_another_issuer_is_refused() -> None:
    fake = FakeProvider()
    client = Client("https://idp.example.org/realms/other", CLIENT_ID, None, fake.transport())
    with pytest.raises(OidcError) as err:
        await client.provider()
    assert err.value.code in ("provider_error", "bad_discovery")


# --- signing in -------------------------------------------------------------------------


@pytest.fixture
def fake() -> FakeProvider:
    return FakeProvider()


def _settings(make_settings: Callable[..., Settings], **oidc: Any) -> Settings:
    from pydantic import SecretStr

    return make_settings(
        auth=AuthSettings(
            cookie_secure=False,
            oidc=OidcSettings(
                issuer=ISSUER, client_id=CLIENT_ID, client_secret=SecretStr("a secret"), **oidc
            ),
        )
    )


@pytest.fixture
def sso(make_settings: Callable[..., Settings], fake: FakeProvider) -> Iterator[TestClient]:
    settings = _settings(
        make_settings,
        label="Acme ID",
        create_people=True,
        group_roles=[
            {"group": "it-staff", "role": "analyst"},
            {"group": "seetact-admins", "role": "admin"},
        ],
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as client:
        runtime_of(client).sso.transport = fake.transport()
        runtime_of(client).sso._client = None
        yield client


def _go(c: TestClient, fake: FakeProvider, start: str = "/login/oidc", **claims: Any) -> Any:
    """Start at seetact, 'sign in' at the provider, come back; the final response."""
    if start == "/login/oidc":
        r = c.get(start, follow_redirects=False)
    else:
        r = c.post(start, follow_redirects=False)
    assert r.status_code == 303, r.text
    query = parse_qs(urlsplit(r.headers["location"]).query)
    assert query["code_challenge_method"] == ["S256"]
    assert query["redirect_uri"][0].endswith("/login/oidc/callback")
    fake.claims = fake.claims_for(query["nonce"][0], **claims)
    return c.get(
        "/login/oidc/callback",
        params={"code": "the-code", "state": query["state"][0]},
        follow_redirects=False,
    )


def _actions(c: TestClient) -> list[tuple[str, Any]]:
    rt = runtime_of(c)

    async def go() -> list[tuple[str, Any]]:
        async with rt.sessionmaker() as s:
            return [(r.action, r.details) for r in (await s.scalars(select(AuditEntry))).all()]

    return call(c, go)  # type: ignore[no-any-return]


def test_the_sign_in_page_offers_the_provider(sso: TestClient) -> None:
    page = sso.get("/login").text
    assert "Sign in with Acme ID" in page
    assert 'href="/login/oidc"' in page


def test_someone_not_linked_without_a_role_stays_out(sso: TestClient, fake: FakeProvider) -> None:
    r = _go(sso, fake, groups=["visitors"])
    assert r.status_code == 401
    assert "give no access" in r.text
    assert ("auth.sso_failed", {"reason": "no_role"}) in [
        (a, {k: v for k, v in d.items() if k == "reason"}) for a, d in _actions(sso)
    ]


def test_a_person_is_created_from_groups_and_follows_them(
    sso: TestClient, fake: FakeProvider
) -> None:
    r = _go(sso, fake, groups=["it-staff"], preferred_username="dana")
    assert r.status_code == 200
    assert 'http-equiv="refresh" content="0;url=/"' in r.text
    me = sso.get("/api/v1/me").json()
    assert me["login"] == "dana"
    assert me["role"] == "analyst"
    assert me["roles_from_provider"] is True
    assert me["local_password"] is False
    assert "Change the password" not in sso.get("/profile").text
    # the groups are read again at every sign-in
    sso.cookies.clear()
    _go(sso, fake, groups=["seetact-admins"], preferred_username="dana")
    assert sso.get("/api/v1/me").json()["role"] == "admin"
    sso.cookies.clear()
    r = _go(sso, fake, groups=[], preferred_username="dana")
    assert r.status_code == 403
    assert sso.get("/api/v1/me").status_code == 401
    # the token request carried the code, the PKCE verifier and the secret, by Basic auth
    sent = fake.token_requests[-1]
    form = parse_qs(sent.content.decode())
    assert form["code"] == ["the-code"]
    assert len(form["code_verifier"][0]) >= 43
    assert sent.headers["authorization"].startswith("Basic ")


def test_a_wrong_state_or_no_sign_in_started_is_refused(
    sso: TestClient, fake: FakeProvider
) -> None:
    r = sso.get("/login/oidc", follow_redirects=False)
    query = parse_qs(urlsplit(r.headers["location"]).query)
    fake.claims = fake.claims_for(query["nonce"][0], groups=["it-staff"])
    bad = sso.get("/login/oidc/callback", params={"code": "c", "state": "forged"})
    assert bad.status_code == 401
    sso.cookies.clear()
    none = sso.get("/login/oidc/callback", params={"code": "c", "state": query["state"][0]})
    assert none.status_code == 401
    reasons = [d.get("reason") for a, d in _actions(sso) if a == "auth.sso_failed"]
    assert reasons == ["wrong_state", "no_sign_in_started"]


@pytest.fixture
def linking(
    make_settings: Callable[..., Settings], fake: FakeProvider, two_sites: Settings
) -> Iterator[TestClient]:
    settings = _settings(make_settings, label="Acme ID")
    settings = two_sites.model_copy(update={"auth": settings.auth})
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as client:
        runtime_of(client).sso.transport = fake.transport()
        yield client


def test_a_person_links_their_own_account_then_signs_in_with_it(
    linking: TestClient, fake: FakeProvider
) -> None:
    c = linking
    person(c, "pat", "viewer")
    # not linked yet: refused, and nobody is created
    r = _go(c, fake, preferred_username="pat")
    assert r.status_code == 401
    assert "not linked" in r.text
    pat = as_(c, "pat")
    assert "Link my Acme ID account" in pat.get("/profile").text
    back = _go(pat, fake, start="/profile/sso/link")
    assert back.status_code == 200
    onward = back.text.split('content="0;url=', 1)[1].split('"', 1)[0].replace("&amp;", "&")
    assert onward.startswith("/profile/sso/finish?r=")
    done = pat.get(onward, follow_redirects=False)
    assert done.status_code == 303
    assert done.headers["location"] == "/profile?done=linked"
    assert pat.get("/api/v1/me").json()["sso_linked"] is True
    # the link cannot be replayed by someone else's session
    person(c, "eve", "viewer")
    eve = as_(c, "eve")
    assert eve.get(onward).status_code == 401
    # pat signs in with the provider; roles stay as the admin set them
    c.cookies.clear()
    r = _go(c, fake, preferred_username="anything")
    assert r.status_code == 200
    me = c.get("/api/v1/me").json()
    assert me["login"] == "pat"
    assert me["sites"] == {"north": "viewer"}
    assert ("auth.login", "sso") in [(a, d.get("via")) for a, d in _actions(c)]
    # a disabled person stays out
    rt = runtime_of(c)

    async def disable() -> None:
        async with rt.sessionmaker.begin() as s:
            u = (await s.scalars(select(User).where(User.login == "pat"))).one()
            u.disabled = True

    call(c, disable)
    c.cookies.clear()
    assert _go(c, fake).status_code == 403


# --- Settings, Access ------------------------------------------------------------------


def test_an_admin_sets_the_provider_from_settings(client: TestClient, fake: FakeProvider) -> None:
    assert login(client) == 303
    client.headers.update(csrf_header(client))
    runtime_of(client).sso.transport = fake.transport()
    empty = client.get("/api/v1/settings/access").json()
    assert empty["origin"] is None
    assert empty["redirect_uri"].endswith("/login/oidc/callback")
    body = {
        "issuer": ISSUER,
        "client_id": CLIENT_ID,
        "client_secret": "the client secret",
        "label": "Acme ID",
        "group_roles": [{"group": "it", "role": "viewer", "site": "nowhere"}],
        "revision": 0,
    }
    assert client.put("/api/v1/settings/access", json=body).status_code == 422  # no such site
    body["group_roles"] = [{"group": "it", "role": "viewer"}]
    saved = client.put("/api/v1/settings/access", json=body).json()
    assert saved["origin"] == "runtime"
    assert saved["has_client_secret"] is True
    assert "the client secret" not in json.dumps(saved)
    assert client.put("/api/v1/settings/access", json=body).status_code == 409  # stale
    assert client.post("/api/v1/settings/access/test").json()["ok"] is True
    assert "Sign in with Acme ID" in client.get("/login").text
    page = client.get("/settings/access").text
    assert "/login/oidc/callback" in page
    assert "it = viewer" in page
    rt = runtime_of(client)

    async def stored() -> bytes:
        async with rt.sessionmaker() as s:
            row = await s.get(SsoProvider, "oidc")
            assert row is not None
            assert row.secret_ciphertext is not None
            return row.secret_ciphertext + json.dumps(row.config).encode()

    assert b"the client secret" not in call(client, stored)
    # the page saves with the secret kept and mappings as lines
    form = client.post(
        "/settings/access",
        data={
            "issuer": ISSUER,
            "client_id": CLIENT_ID,
            "label": "Acme ID",
            "mappings": "it = analyst\nops = admin @ default",
            "revision": "1",
        },
        follow_redirects=False,
    )
    assert form.status_code == 303, form.text
    now = client.get("/api/v1/settings/access").json()
    assert now["has_client_secret"] is True
    assert now["group_roles"] == [
        {"group": "it", "role": "analyst", "site": None},
        {"group": "ops", "role": "admin", "site": "default"},
    ]
    bad = client.post(
        "/settings/access", data={"issuer": ISSUER, "client_id": "x", "mappings": "it"}
    )
    assert bad.status_code == 422
    assert client.delete("/api/v1/settings/access?revision=2").status_code == 204
    assert "Sign in with" not in client.get("/login").text
    actions = [a for a, _d in _actions(client)]
    assert "sso.changed" in actions
    assert "sso.removed" in actions


def test_a_provider_in_the_configuration_file_is_read_only(sso: TestClient) -> None:
    assert login(sso, ADMIN_LOGIN) == 303
    sso.headers.update(csrf_header(sso))
    view = sso.get("/api/v1/settings/access").json()
    assert view["origin"] == "config"
    body = {"issuer": ISSUER, "client_id": "x", "revision": 0}
    assert sso.put("/api/v1/settings/access", json=body).status_code == 409
    assert "Set in the configuration file" in sso.get("/settings/access").text
