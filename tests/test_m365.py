"""Microsoft 365 collector (ADR 0039): allow-listed operations, the read-only client,
the cursor kept in plugin state."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx2 as httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID
from pydantic import ValidationError

from teufelsberg.collectors.m365.client import M365Error, ManagementClient, client_assertion
from teufelsberg.collectors.m365.mapping import ALLOWED_OPERATIONS, to_event
from teufelsberg.collectors.m365.plugin import CONTENT_TYPES, M365Collector, M365Options, Reader
from teufelsberg.engine.model import MODEL_ATTRIBUTES
from teufelsberg.plugins.api import check_state

RECORDS: dict[str, dict[str, Any]] = {
    k: v
    for k, v in json.loads(
        (Path(__file__).parent / "fixtures" / "m365" / "records.json").read_text()
    ).items()
    if not k.startswith("_")
}
TENANT = "11111111-1111-1111-1111-111111111111"
APP = "22222222-2222-2222-2222-222222222222"
NOW = datetime(2026, 3, 1, 13, 0, tzinfo=UTC)


def _ev(name: str) -> Any:
    return to_event(RECORDS[name])


# --- mapping -------------------------------------------------------------------------


def test_sign_ins() -> None:
    ok = _ev("signin_success")
    assert (ok.category, ok.attributes["outcome"], ok.actor) == (
        "authentication",
        "success",
        "198.51.100.20",
    )
    assert ok.identity == {"upn": "mario.rossi@example.test"}
    assert ok.observed_at == datetime(2026, 3, 1, 12, 0, tzinfo=UTC)
    bad = _ev("signin_failed_password")
    assert bad.attributes["outcome"] == "failure"
    assert bad.personal == {"username": "admin@example.test"}  # may not exist: a pseudonym
    assert bad.identity == {}
    assert bad.actor == "203.0.113.7"  # ActorIpAddress when ClientIP is null (Entra)


def test_an_mfa_denial_names_the_real_account() -> None:
    ev = _ev("signin_mfa_denied")
    assert ev.attributes["mfa"] == "denied"
    assert ev.attributes["outcome"] == "failure"
    assert ev.identity == {"upn": "mario.rossi@example.test"}  # the password was right


def test_an_mfa_prompt_is_not_a_failure() -> None:
    ev = _ev("signin_mfa_required")
    assert ev.attributes["mfa"] == "required"
    assert "outcome" not in ev.attributes  # never counted in a burst of failures
    assert ev.actor == "2001:db8::20"  # "[addr]:port" parsed


def test_directory_changes() -> None:
    role = _ev("role_assigned")
    assert role.attributes["change"] == "role_assigned"
    assert role.identity == {"upn": "helper@example.test"}  # the member, not the admin
    assert _ev("user_added").attributes["change"] == "account_created"
    consent = _ev("app_consent")
    assert consent.attributes["change"] == "app_consent"
    assert consent.identity == {"upn": "mario.rossi@example.test"}
    assert _ev("mfa_method_changed").attributes["change"] == "mfa_method_changed"
    assert _ev("user_updated_other") is None  # a job title is not security-relevant


def test_mail_rules() -> None:
    both = _ev("inbox_rule_forward_delete")
    assert both.attributes["change"] == "mail_forward_and_hide"
    assert both.actor == "203.0.113.8"  # "addr:port" parsed
    assert both.severity == 70
    assert _ev("inbox_rule_move_rss").attributes["change"] == "mail_rule_hiding"
    assert _ev("inbox_rule_harmless") is None
    assert _ev("outlook_rule_forward").attributes["change"] == "mail_forwarding_created"
    fwd = _ev("mailbox_forwarding")
    assert fwd.attributes["change"] == "mail_forwarding_created"
    assert fwd.identity == {"upn": "cfo@example.test"}  # the mailbox, not the admin
    assert _ev("mailbox_other_setting") is None


def test_everything_else_is_dropped_before_ingestion() -> None:
    assert _ev("file_accessed") is None  # ADR 0013: not a log platform
    assert _ev("mail_read") is None
    assert "FileAccessed" not in ALLOWED_OPERATIONS


def test_no_clear_account_in_attributes_and_only_declared_attributes() -> None:
    declared = M365Collector.normalized_attributes or frozenset()
    for name in RECORDS:
        ev = _ev(name)
        if ev is None:
            continue
        text = json.dumps(ev.attributes)
        assert "@example.test" not in text, name
        assert {k for k in ev.attributes if k in MODEL_ATTRIBUTES} <= declared, name


# --- options -------------------------------------------------------------------------


def test_exactly_one_credential() -> None:
    base = {"tenant_id": TENANT, "client_id": APP}
    M365Options.model_validate({**base, "certificate_file": "/run/secrets/m365.pem"})
    with pytest.raises(ValidationError):
        M365Options.model_validate(base)
    with pytest.raises(ValidationError):
        M365Options.model_validate({**base, "certificate_file": "/a", "client_secret_file": "/b"})
    with pytest.raises(ValidationError):
        M365Options.model_validate(
            {"tenant_id": "contoso", "client_id": APP, "certificate_file": "/a"}
        )


# --- client --------------------------------------------------------------------------


class FakeMicrosoft:
    """The two Microsoft hosts the client may call, recorded."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict[str, list[str]]]] = []
        self.token_error: str | None = None
        self.api_error: tuple[int, str] | None = None
        self.subscriptions: list[dict[str, str]] = []
        self.content: dict[str, list[dict[str, str]]] = {ct: [] for ct in CONTENT_TYPES}
        self.blobs: dict[str, list[dict[str, Any]]] = {}
        self.page_size = 100

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = urlparse(str(request.url))
        query = parse_qs(url.query)
        self.calls.append((request.method, f"{url.scheme}://{url.netloc}{url.path}", query))
        if url.netloc == "login.microsoftonline.com":
            form = parse_qs(request.content.decode())
            self.last_form = form
            if self.token_error:
                return httpx.Response(
                    400,
                    json={
                        "error": "invalid_client",
                        "error_description": self.token_error + ": details",
                    },
                )
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3599})
        assert url.netloc == "manage.office.com"
        assert request.headers["Authorization"] == "Bearer tok"
        if self.api_error:
            status, code = self.api_error
            return httpx.Response(status, json={"error": {"code": code, "message": "x"}})
        if url.path.endswith("/subscriptions/list"):
            return httpx.Response(200, json=self.subscriptions)
        if url.path.endswith("/subscriptions/start"):
            self.subscriptions.append({"contentType": query["contentType"][0], "status": "enabled"})
            return httpx.Response(200, json={})
        if url.path.endswith("/subscriptions/content"):
            items = [
                c
                for c in self.content[query["contentType"][0]]
                if query["startTime"][0] <= c["contentCreated"][:19] < query["endTime"][0]
            ]
            page = int(query.get("nextPage", ["0"])[0])
            chunk = items[page * self.page_size : (page + 1) * self.page_size]
            headers = {}
            if (page + 1) * self.page_size < len(items):
                base = url.query.split("&nextPage")[0]
                nxt = f"https://manage.office.com{url.path}?{base}&nextPage={page + 1}"
                headers["NextPageUri"] = nxt
            return httpx.Response(200, json=chunk, headers=headers)
        if "/audit/" in url.path:
            return httpx.Response(200, json=self.blobs[url.path.rsplit("/", 1)[1]])
        return httpx.Response(404)

    def add_blob(
        self, ct: str, blob_id: str, created: datetime, records: list[dict[str, Any]]
    ) -> None:
        self.content[ct].append(
            {
                "contentType": ct,
                "contentId": blob_id,
                "contentUri": f"https://manage.office.com/api/v1.0/{TENANT}/activity/feed/audit/{blob_id}",
                "contentCreated": created.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            }
        )
        self.blobs[blob_id] = records


def _client(fake: FakeMicrosoft, **kw: Any) -> ManagementClient:
    return ManagementClient(
        TENANT, APP, secret=kw.pop("secret", "s3cret"), transport=httpx.MockTransport(fake), **kw
    )


def _run(coro: Any) -> Any:
    import asyncio

    return asyncio.run(coro)


def test_the_client_makes_only_the_documented_calls() -> None:
    fake = FakeMicrosoft()
    c = _client(fake)
    assert _run(c.ensure_subscriptions(CONTENT_TYPES)) == list(CONTENT_TYPES)
    assert _run(c.ensure_subscriptions(CONTENT_TYPES)) == []  # already enabled
    _run(c.list_content("Audit.Exchange", NOW - timedelta(hours=1), NOW))
    allowed = {
        ("POST", f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"),
        ("GET", f"https://manage.office.com/api/v1.0/{TENANT}/activity/feed/subscriptions/list"),
        ("POST", f"https://manage.office.com/api/v1.0/{TENANT}/activity/feed/subscriptions/start"),
        ("GET", f"https://manage.office.com/api/v1.0/{TENANT}/activity/feed/subscriptions/content"),
    }
    assert {(m, u) for m, u, _ in fake.calls} <= allowed
    assert sum(1 for m, u, _ in fake.calls if "token" in u) == 1  # the token is reused
    assert all(q.get("PublisherIdentifier") == [TENANT] for _, u, q in fake.calls if "manage" in u)
    assert fake.last_form["scope"] == ["https://manage.office.com/.default"]
    assert fake.last_form["client_secret"] == ["s3cret"]


def test_paging_follows_next_page() -> None:
    fake = FakeMicrosoft()
    fake.page_size = 2
    for i in range(5):
        fake.add_blob("Audit.Exchange", f"b{i}", NOW - timedelta(minutes=50 - i), [])
    found = _run(_client(fake).list_content("Audit.Exchange", NOW - timedelta(hours=1), NOW))
    assert [c.content_id for c in found] == ["b0", "b1", "b2", "b3", "b4"]


@pytest.mark.parametrize(
    ("aadsts", "code"),
    [
        ("AADSTS7000215", "m365_bad_secret"),
        ("AADSTS7000222", "m365_secret_expired"),
        ("AADSTS700016", "m365_app_not_found"),
        ("AADSTS90002", "m365_tenant_not_found"),
        ("AADSTS999999", "m365_token_refused"),
    ],
)
def test_sign_in_errors_say_what_to_fix(aadsts: str, code: str) -> None:
    fake = FakeMicrosoft()
    fake.token_error = aadsts
    with pytest.raises(M365Error) as exc:
        _run(_client(fake).ensure_subscriptions(CONTENT_TYPES))
    assert exc.value.code == code
    assert "s3cret" not in str(exc.value)


@pytest.mark.parametrize(
    ("status", "af", "code"),
    [
        (403, "AF10001", "m365_missing_permission"),
        (400, "AF20022", "m365_no_subscription"),
        (400, "AF20023", "m365_subscription_disabled"),
        (429, "AF429", "m365_throttled"),
        (500, "AF50000", "m365_api_error"),
    ],
)
def test_api_errors_say_what_to_fix(status: int, af: str, code: str) -> None:
    fake = FakeMicrosoft()
    fake.api_error = (status, af)
    with pytest.raises(M365Error) as exc:
        _run(_client(fake).ensure_subscriptions(CONTENT_TYPES))
    assert exc.value.code == code


def test_content_outside_microsoft_is_never_fetched() -> None:
    from teufelsberg.collectors.m365.client import Content

    fake = FakeMicrosoft()
    evil = Content("Audit.Exchange", "x", "https://attacker.example/steal", NOW)
    with pytest.raises(M365Error, match="outside"):
        _run(_client(fake).fetch(evil))
    assert not any("attacker" in u for _, u, _ in fake.calls)


def _pem() -> tuple[bytes, Any]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "teufelsberg-test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ) + cert.public_bytes(serialization.Encoding.PEM)
    return pem, cert


def _b64(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def test_a_certificate_signs_the_token_request() -> None:
    pem, cert = _pem()
    url = f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"
    jwt = client_assertion(pem, APP, url, NOW.timestamp())
    head, body, sig = jwt.split(".")
    header, claims = json.loads(_b64(head)), json.loads(_b64(body))
    assert header["alg"] == "RS256"
    assert _b64(header["x5t#S256"]) == cert.fingerprint(hashes.SHA256())
    assert claims["aud"] == url
    assert claims["iss"] == claims["sub"] == APP
    assert claims["exp"] - claims["iat"] == 600
    cert.public_key().verify(  # raises if the signature is wrong
        _b64(sig), f"{head}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256()
    )
    fake = FakeMicrosoft()
    c = ManagementClient(TENANT, APP, certificate_pem=pem, transport=httpx.MockTransport(fake))
    _run(c.ensure_subscriptions(CONTENT_TYPES))
    assert "client_secret" not in fake.last_form
    assert fake.last_form["client_assertion_type"] == [
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    ]


def test_a_certificate_file_without_its_key_is_explained() -> None:
    _, cert = _pem()
    with pytest.raises(M365Error) as exc:
        client_assertion(cert.public_bytes(serialization.Encoding.PEM), APP, "u", 0)
    assert exc.value.code == "m365_bad_certificate_file"


# --- the cursor ----------------------------------------------------------------------


def _poll(
    fake: FakeMicrosoft, state: dict[str, Any], now: datetime
) -> tuple[dict[str, Any], list[Any]]:
    got: list[Any] = []

    async def submit(events: list[Any]) -> None:
        got.extend(events)

    reader = Reader(_client(fake), timedelta(hours=1))
    new_state, gaps = _run(reader.poll(state, now, submit))
    assert gaps == []
    check_state(new_state)  # it fits the plugin state limits
    return new_state, got


def test_a_restart_neither_skips_nor_repeats() -> None:
    fake = FakeMicrosoft()
    fake.add_blob(
        "Audit.AzureActiveDirectory", "b1", NOW - timedelta(minutes=30), [RECORDS["signin_success"]]
    )
    fake.add_blob(
        "Audit.AzureActiveDirectory",
        "b2",
        NOW - timedelta(minutes=5),
        [RECORDS["signin_mfa_denied"]],
    )
    state, first = _poll(fake, {}, NOW)
    assert [e.type for e in first] == ["m365.signin.success", "m365.signin.mfa_denied"]
    # a new process: only the saved state carries over
    fake.add_blob(
        "Audit.AzureActiveDirectory", "b3", NOW + timedelta(minutes=3), [RECORDS["role_assigned"]]
    )
    _, second = _poll(fake, state, NOW + timedelta(minutes=10))
    assert [e.type for e in second] == ["m365.directory.role_assigned"]  # b2 not again


def test_a_blob_listed_late_inside_the_overlap_is_still_read() -> None:
    fake = FakeMicrosoft()
    state, _ = _poll(fake, {}, NOW)
    # created before the last poll, but listed by Microsoft only afterwards
    fake.add_blob(
        "Audit.Exchange", "late", NOW - timedelta(minutes=2), [RECORDS["inbox_rule_move_rss"]]
    )
    _, got = _poll(fake, state, NOW + timedelta(minutes=5))
    assert [e.type for e in got] == ["m365.mail.mail_rule_hiding"]


def test_without_state_only_a_bounded_window_is_read() -> None:
    fake = FakeMicrosoft()
    fake.add_blob(
        "Audit.Exchange", "old", NOW - timedelta(hours=5), [RECORDS["mailbox_forwarding"]]
    )
    _, got = _poll(fake, {}, NOW)
    assert got == []  # older than first_lookback (1 h)


def test_a_long_outage_is_read_in_24_hour_windows_and_a_lost_week_is_reported() -> None:
    fake = FakeMicrosoft()
    start = NOW - timedelta(days=3)
    state = {"cursor": {ct: start.strftime("%Y-%m-%dT%H:%M:%SZ") for ct in CONTENT_TYPES}}
    fake.add_blob("Audit.Exchange", "d2", NOW - timedelta(days=2), [RECORDS["mailbox_forwarding"]])
    _, got = _poll(fake, state, NOW)
    assert [e.type for e in got] == ["m365.mail.mailbox_forwarding"]
    windows = [q for _, u, q in fake.calls if u.endswith("/content")]
    for q in windows:
        a = datetime.fromisoformat(q["startTime"][0])
        b = datetime.fromisoformat(q["endTime"][0])
        assert b - a <= timedelta(hours=24)

    old = {
        "cursor": {
            ct: (NOW - timedelta(days=9)).strftime("%Y-%m-%dT%H:%M:%SZ") for ct in CONTENT_TYPES
        }
    }

    async def submit(events: list[Any]) -> None:
        return None

    _, gaps = _run(Reader(_client(fake), timedelta(hours=1)).poll(old, NOW, submit))
    assert gaps == list(CONTENT_TYPES)


def test_a_record_in_two_blobs_counts_once() -> None:
    fake = FakeMicrosoft()
    rec = RECORDS["signin_mfa_denied"]
    fake.add_blob("Audit.AzureActiveDirectory", "x1", NOW - timedelta(minutes=20), [rec])
    fake.add_blob("Audit.AzureActiveDirectory", "x2", NOW - timedelta(minutes=10), [rec])
    _, got = _poll(fake, {}, NOW)
    assert len(got) == 1


# --- the polling loop ----------------------------------------------------------------


class FakeCtx:
    def __init__(self, tmp: Path, iterations: int = 1) -> None:
        secret = tmp / "m365.secret"
        secret.write_text("s3cret\n")
        self.options = M365Options.model_validate(
            {"tenant_id": TENANT, "client_id": APP, "client_secret_file": str(secret)}
        ).model_dump()
        self.source_name = "m365"
        self.state: dict[str, Any] = {}
        self.events: list[Any] = []
        self.errors: list[tuple[str, str]] = []
        self.heartbeats = 0
        self.left = iterations

        class Log:
            def info(self, *a: Any, **k: Any) -> None:
                return None

            warning = error = info

        self.log = Log()

    def secret(self, option: str) -> str:
        return Path(self.options[option]).read_text().strip()

    async def submit(self, events: list[Any]) -> None:
        self.events.extend(events)

    async def heartbeat(self) -> None:
        self.heartbeats += 1

    async def report_error(self, message: str, *, code: str = "plugin_error") -> None:
        self.errors.append((code, message))

    async def load_state(self) -> dict[str, Any]:
        return dict(self.state)

    async def save_state(self, state: dict[str, Any]) -> None:
        self.state = check_state(state)

    async def pause(self, seconds: float) -> bool:
        self.left -= 1
        return self.left <= 0


def test_a_poll_subscribes_reads_saves_and_beats(tmp_path: Path) -> None:
    fake = FakeMicrosoft()
    fake.add_blob(
        "Audit.Exchange",
        "b1",
        datetime.now(UTC) - timedelta(minutes=10),
        [RECORDS["inbox_rule_forward_delete"], RECORDS["mail_read"]],
    )
    ctx = FakeCtx(tmp_path)
    _run(M365Collector().run(ctx, transport=httpx.MockTransport(fake)))  # type: ignore[arg-type]
    assert {s["contentType"] for s in fake.subscriptions} == set(CONTENT_TYPES)
    assert [e.type for e in ctx.events] == ["m365.mail.mail_forward_and_hide"]
    assert set(ctx.state["cursor"]) == set(CONTENT_TYPES)
    assert ctx.heartbeats == 1
    assert ctx.errors == []


def test_a_refused_secret_marks_the_source_and_keeps_polling(tmp_path: Path) -> None:
    fake = FakeMicrosoft()
    fake.token_error = "AADSTS7000222"
    ctx = FakeCtx(tmp_path, iterations=2)
    _run(M365Collector().run(ctx, transport=httpx.MockTransport(fake)))  # type: ignore[arg-type]
    assert [c for c, _ in ctx.errors] == ["m365_secret_expired", "m365_secret_expired"]
    assert all("s3cret" not in m for _, m in ctx.errors)
    assert ctx.heartbeats == 0  # silence is not safety: a failing source is not alive


# --- end to end ----------------------------------------------------------------------


def test_mfa_fatigue_and_a_hiding_rule_through_the_engine(
    make_settings: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sqlalchemy import select
    from starlette.testclient import TestClient

    from teufelsberg.app import create_app
    from teufelsberg.db.models import EngineInput
    from teufelsberg.engine.pipeline import CORRELATION_SOURCE

    from .ingest_support import call, runtime_of

    async def no_polling(self: Any, ctx: Any, transport: Any = None) -> None:
        return None

    monkeypatch.setattr(M365Collector, "run", no_polling)
    secret = tmp_path / "m365.secret"
    secret.write_text("s3cret\n")
    settings = make_settings(
        sites=[{"name": "default", "internal_networks": ["192.0.2.0/24"]}],
        sources=[
            {
                "name": "m365",
                "plugin": "m365",
                "options": {
                    "tenant_id": TENANT,
                    "client_id": APP,
                    "client_secret_file": str(secret),
                },
            }
        ],
    )
    denied = RECORDS["signin_mfa_denied"]
    batches = [
        [to_event({**denied, "Id": f"d{i}"}) for i in range(3)],
        [to_event(RECORDS["signin_success"])],
        [to_event(RECORDS["inbox_rule_forward_delete"])],
    ]
    with TestClient(create_app(settings)) as c:
        rt = runtime_of(c)
        ctx = rt.plugin_host.context("m365")
        service = rt.engine_service
        assert service is not None
        for i, batch in enumerate(batches):
            call(c, lambda batch=batch: ctx.submit(batch))
            now = datetime.now(UTC) + timedelta(minutes=i)
            call(c, lambda now=now: service.step(now))

        async def rows() -> list[EngineInput]:
            async with rt.sessionmaker() as s:
                q = select(EngineInput).where(EngineInput.kind == "event").order_by(EngineInput.seq)
                return list((await s.execute(q)).scalars())

        inputs = call(c, rows)
    hits = [r.payload["type"] for r in inputs if r.payload["source_id"] == CORRELATION_SOURCE]
    assert hits == [
        "corr.mfa_denials_burst",
        "corr.mfa_fatigue_then_success",
        "corr.mail_rule_forward_and_hide",
    ]
    assert "mario.rossi" not in json.dumps([r.payload for r in inputs])  # tokens only
