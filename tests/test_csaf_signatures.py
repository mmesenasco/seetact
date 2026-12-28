"""OpenPGP signatures of CSAF documents, checked with sqv (ADR 0036).

The keys in fixtures/csaf/openpgp are throwaway test keys made for these tests
(only the public halves are kept); the document is the synthetic advisory of
test_csaf. Tests that run sqv are skipped where it is not installed.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from pydantic import ValidationError
from sqlalchemy import select, text
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import CsafAdvisory, CsafProviderKey, Source
from teufelsberg.feeds import FeedCore
from teufelsberg.feeds.csaf import CsafFeed, CsafOptions, FeedError, ProviderOptions, signatures
from teufelsberg.feeds.openpgp import Sqv, normalise_fingerprint

from .conftest import csrf_header, login
from .helpers import run_sql
from .ingest_support import call, runtime_of

FIXTURES = Path(__file__).parent / "fixtures" / "csaf" / "openpgp"
DOC = (FIXTURES / "test-2099-001.json").read_bytes()
SIG = (FIXTURES / "test-2099-001.json.asc").read_bytes()
SIG_ROTATED = (FIXTURES / "test-2099-001.json.rotated.asc").read_bytes()
KEY = (FIXTURES / "psirt.asc").read_bytes()
KEY_ROTATED = (FIXTURES / "rotated.asc").read_bytes()
FPR = "AC359291EAD2B9A7C2A0A7958ABB702C145F28D3"
FPR_ROTATED = "0F7611ACDDB3A878847DEC3BEB0DDA27B93E9300"
BASE = "https://csaf.acme.example/.well-known/csaf/"
META = BASE + "provider-metadata.json"
DOC_URL = BASE + "white/2026/test-2099-001.json"
T0 = datetime(2026, 11, 25, 12, tzinfo=UTC)

SQV = Sqv.find()
needs_sqv = pytest.mark.skipif(SQV is None, reason="sqv is not installed")


def provider(
    *,
    signature: bytes | None = SIG,
    key: bytes = KEY,
    declared: str | None = FPR,
    changed: str = "2026-11-20T10:00:00+00:00",
) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == META:
            keys = [{"url": BASE + "key.asc", **({"fingerprint": declared} if declared else {})}]
            return httpx.Response(
                200,
                json={
                    "public_openpgp_keys": keys,
                    "distributions": [{"directory_url": BASE + "white/"}],
                },
            )
        if url == BASE + "white/changes.csv":
            return httpx.Response(200, text=f'"2026/test-2099-001.json","{changed}"\n')
        if url == DOC_URL:
            return httpx.Response(200, content=DOC)
        if url == DOC_URL + ".sha512":
            return httpx.Response(200, text=hashlib.sha512(DOC).hexdigest())
        if url == DOC_URL + ".asc" and signature is not None:
            return httpx.Response(200, content=signature)
        if url == BASE + "key.asc":
            return httpx.Response(200, content=key)
        return httpx.Response(404)

    return httpx.MockTransport(handler)


# --- pieces ---------------------------------------------------------------------------------


def test_fingerprints_are_normalised_and_validated() -> None:
    spaced = " ".join(FPR[i : i + 4] for i in range(0, 40, 4)).lower()
    assert normalise_fingerprint(spaced) == FPR
    assert normalise_fingerprint("0x" + FPR) == FPR
    assert normalise_fingerprint("ABCD") is None
    options = ProviderOptions(name="acme", url=META, fingerprints=[spaced, FPR])
    assert options.fingerprints == [FPR]
    with pytest.raises(ValidationError):
        ProviderOptions(name="acme", url=META, fingerprints=["not-a-fingerprint"])
    assert CsafOptions().verify_signatures == "optional"


@needs_sqv
def test_sqv_reports_the_signer() -> None:
    assert SQV is not None

    async def go() -> list[set[str]]:
        return [
            await SQV.signers([KEY], SIG, DOC),
            await SQV.signers([KEY, KEY_ROTATED], SIG_ROTATED, DOC),
            await SQV.signers([KEY], SIG_ROTATED, DOC),  # signed by another key
            await SQV.signers([KEY], SIG, DOC + b" "),  # tampered
            await SQV.signers([KEY], b"garbage", DOC),
            await SQV.signers([], SIG, DOC),
        ]

    assert asyncio.run(go()) == [{FPR}, {FPR_ROTATED}, set(), set(), set(), set()]


def test_without_sqv_only_required_fails() -> None:
    core = FeedCore(None, "site", "source")  # type: ignore[arg-type]
    acme = ProviderOptions(name="acme", url=META)

    async def go(mode: str, opts: ProviderOptions = acme) -> Any:
        async with httpx.AsyncClient(transport=provider()) as http:
            return await signatures(http, core, opts, mode, None)

    assert asyncio.run(go("optional")) is None
    assert asyncio.run(go("off")) is None
    for mode, opts in (
        ("required", acme),
        ("optional", ProviderOptions(name="acme", url=META, require_signature=True)),
    ):
        with pytest.raises(FeedError) as err:
            asyncio.run(go(mode, opts))
        assert err.value.code == "verifier_missing"


# --- through the feed -----------------------------------------------------------------------


@pytest.fixture
def client(make_settings: Callable[..., Settings], tmp_path: Path) -> Iterator[TestClient]:
    settings = make_settings(
        sources=[
            {
                "name": "advisories",
                "plugin": "csaf",
                "options": {"directory": str(tmp_path), "interval_h": 168},
            }
        ]
    )
    with TestClient(create_app(settings)) as c:
        yield c


def _core(client: TestClient) -> FeedCore:
    rt = runtime_of(client)

    async def go() -> str:
        async with rt.sessionmaker() as s:
            row = (
                await s.execute(select(Source).where(Source.config_ref == "advisories"))
            ).scalar_one()
            return row.id

    return FeedCore(rt.sessionmaker, rt.site_ids["default"], call(client, go), rt.writer)


def _read(
    client: TestClient,
    transport: httpx.MockTransport,
    mode: str = "optional",
    sqv: Sqv | None = SQV,
    **provider_options: Any,
) -> None:
    core = _core(client)
    options = CsafOptions(verify_signatures=mode)  # type: ignore[arg-type]
    acme = ProviderOptions(name="acme", url=META, **provider_options)

    async def go() -> None:
        async with httpx.AsyncClient(transport=transport) as http:
            await CsafFeed()._read_provider(core, http, acme, options, T0, sqv)

    call(client, go)


def _rows(client: TestClient, model: Any) -> list[Any]:
    async def go() -> list[Any]:
        async with runtime_of(client).sessionmaker() as s:
            return list((await s.execute(select(model))).scalars().all())

    return list(call(client, go))


def _code(client: TestClient, transport: httpx.MockTransport, **kw: Any) -> str:
    with pytest.raises(FeedError) as err:
        _read(client, transport, **kw)
    return err.value.code


@needs_sqv
def test_a_signed_document_is_verified_and_the_key_pinned(client: TestClient) -> None:
    _read(client, provider())
    (advisory,) = _rows(client, CsafAdvisory)
    assert advisory.signature_verified
    (key,) = _rows(client, CsafProviderKey)
    assert (key.provider, key.fingerprint) == ("acme", FPR)
    rows = run_sql(
        runtime_of(client).settings,
        text("SELECT details FROM audit_entry WHERE action = 'csaf.key_pinned'"),
    )
    details = rows[0][0]
    assert (json.loads(details) if isinstance(details, str) else details) == {
        "provider": "acme",
        "fingerprint": FPR,
    }


@needs_sqv
def test_a_new_signing_key_is_refused_until_configured(client: TestClient) -> None:
    _read(client, provider())
    # the provider publishes a new revision, signed with another key it now declares
    rotated = provider(
        signature=SIG_ROTATED,
        key=KEY_ROTATED,
        declared=FPR_ROTATED,
        changed="2026-11-21T10:00:00+00:00",
    )
    assert _code(client, rotated) == "signing_key_changed"


@needs_sqv
def test_configured_fingerprints_win_over_first_use(client: TestClient) -> None:
    rotated = provider(signature=SIG_ROTATED, key=KEY_ROTATED, declared=FPR_ROTATED)
    assert _code(client, provider(), fingerprints=[FPR_ROTATED]) == "signing_key_changed"
    _read(client, rotated, fingerprints=[FPR_ROTATED])
    assert _rows(client, CsafAdvisory)[0].signature_verified
    # nothing pinned in the database: the YAML decides; the refused key is kept as proposed
    assert [(k.status, k.fingerprint) for k in _rows(client, CsafProviderKey)] == [
        ("proposed", FPR)
    ]


@needs_sqv
@pytest.mark.parametrize(
    ("transport", "code"),
    [
        (provider(signature=SIG_ROTATED), "signature_invalid"),
        (provider(signature=b"-----BEGIN PGP SIGNATURE-----\nnope\n"), "signature_invalid"),
        (provider(declared=FPR_ROTATED), "signing_key_mismatch"),
    ],
)
def test_bad_signatures_refuse_the_document(
    client: TestClient, transport: httpx.MockTransport, code: str
) -> None:
    assert _code(client, transport) == code
    assert _rows(client, CsafAdvisory) == []


@needs_sqv
def test_unsigned_documents_depend_on_the_setting(client: TestClient) -> None:
    unsigned = provider(signature=None)
    assert _code(client, unsigned, mode="required") == "signature_missing"
    assert _code(client, unsigned, require_signature=True) == "signature_missing"
    _read(client, unsigned)
    (advisory,) = _rows(client, CsafAdvisory)
    assert not advisory.signature_verified


def test_without_sqv_optional_stores_unverified(client: TestClient) -> None:
    _read(client, provider(), sqv=None)
    (advisory,) = _rows(client, CsafAdvisory)
    assert not advisory.signature_verified
    later = provider(changed="2026-11-21T10:00:00+00:00")
    assert _code(client, later, mode="required", sqv=None) == "verifier_missing"


# --- a changed key, accepted or forgotten from the UI ----------------------------------------

ROTATED_LATER = dict(
    signature=SIG_ROTATED,
    key=KEY_ROTATED,
    declared=FPR_ROTATED,
    changed="2026-11-21T10:00:00+00:00",
)


@pytest.fixture
def keyed(make_settings: Callable[..., Settings], tmp_path: Path) -> Iterator[TestClient]:
    settings = make_settings(
        sources=[
            {
                "name": "advisories",
                "plugin": "csaf",
                "options": {
                    "directory": str(tmp_path),
                    "interval_h": 168,
                    "providers": [
                        {"name": "acme", "url": META},
                        {"name": "fixed", "url": BASE + "fixed/", "fingerprints": [FPR]},
                    ],
                },
            }
        ]
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _audit(client: TestClient, action: str) -> list[Any]:
    rows = run_sql(
        runtime_of(client).settings,
        text("SELECT details FROM audit_entry WHERE action = :a ORDER BY seq").bindparams(a=action),
    )
    return [json.loads(r[0]) if isinstance(r[0], str) else r[0] for r in rows]


def _keys(client: TestClient) -> dict[str, Any]:
    response = client.get("/api/v1/sources/advisories/csaf-keys")
    assert response.status_code == 200, response.text
    return {p["provider"]: p for p in response.json()["providers"]}


@needs_sqv
def test_a_changed_key_waits_for_a_person_then_is_accepted(keyed: TestClient) -> None:
    _read(keyed, provider())
    for _ in range(2):  # proposed once, audited once
        assert _code(keyed, provider(**ROTATED_LATER)) == "signing_key_changed"
    assert len(_audit(keyed, "csaf.key_proposed")) == 1
    acme = _keys(keyed)["acme"]
    assert [k["fingerprint"] for k in acme["pinned"]] == [FPR]
    assert [k["fingerprint"] for k in acme["proposed"]] == [FPR_ROTATED]
    url = "/api/v1/sources/advisories/csaf-keys/acme/accept"
    assert keyed.post(url, json={"fingerprint": FPR}).status_code == 409  # not proposed
    page = keyed.get("/settings/sources/advisories").text
    assert "Accept the new key" in page
    assert " ".join(FPR_ROTATED[i : i + 4] for i in range(0, 40, 4)) in page
    done = keyed.post(
        "/settings/sources/advisories/csaf-keys/acme/accept",
        data={"fingerprint": FPR_ROTATED, "csrf_token": keyed.headers["X-CSRF-Token"]},
        follow_redirects=False,
    )
    assert done.status_code == 303
    acme = _keys(keyed)["acme"]
    assert ([k["fingerprint"] for k in acme["pinned"]], acme["proposed"]) == ([FPR_ROTATED], [])
    assert _audit(keyed, "csaf.key_accepted") == [
        {"provider": "acme", "from": [FPR], "to": FPR_ROTATED}
    ]
    _read(keyed, provider(**ROTATED_LATER))  # the new revision now goes through
    assert _rows(keyed, CsafAdvisory)[0].signature_verified


@needs_sqv
def test_forgetting_lets_the_next_signature_pin_again(keyed: TestClient) -> None:
    _read(keyed, provider())
    url = "/api/v1/sources/advisories/csaf-keys/acme/forget"
    assert keyed.post(url).json()["providers"][0]["pinned"] == []
    assert _audit(keyed, "csaf.key_forgotten") == [{"provider": "acme", "fingerprints": [FPR]}]
    _read(keyed, provider(**ROTATED_LATER))
    assert [k["fingerprint"] for k in _keys(keyed)["acme"]["pinned"]] == [FPR_ROTATED]


def test_keys_set_in_the_configuration_are_changed_there(keyed: TestClient) -> None:
    fixed = _keys(keyed)["fixed"]
    assert (fixed["configured"], fixed["pinned"]) == ([FPR], [])
    base = "/api/v1/sources/advisories/csaf-keys"
    assert keyed.post(f"{base}/fixed/forget").status_code == 409
    accept = keyed.post(f"{base}/fixed/accept", json={"fingerprint": FPR_ROTATED})
    assert accept.status_code == 409
    assert keyed.post(f"{base}/nobody/forget").status_code == 404
    assert "Change it there" in keyed.get("/settings/sources/advisories").text


def test_key_changes_need_admin_and_a_csaf_source(keyed: TestClient) -> None:
    token = keyed.post("/api/v1/tokens", json={"name": "screen", "scopes": ["read"]}).json()[
        "token"
    ]
    keyed.cookies.clear()
    keyed.headers.clear()
    reader = {"Authorization": f"Bearer {token}"}
    base = "/api/v1/sources/advisories/csaf-keys"
    assert keyed.get(base, headers=reader).status_code == 200
    assert keyed.post(f"{base}/acme/forget", headers=reader).status_code == 403
    assert keyed.get("/api/v1/sources/nope/csaf-keys", headers=reader).status_code == 404
