"""OpenCanary collector: webhook bodies, logtype mapping, credentials never stored."""

from __future__ import annotations

import json
import urllib.parse
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy import text
from starlette.testclient import TestClient

from teufelsberg.collectors.opencanary.mapping import LOGTYPES
from teufelsberg.collectors.opencanary.plugin import OpenCanaryCollector
from teufelsberg.plugins.api import EventIn, PayloadError

from .helpers import run_sql
from .ingest_support import SECRET, push, runtime_of

RECORDS: dict[str, dict[str, Any]] = json.loads(
    (Path(__file__).parent / "fixtures" / "opencanary" / "records.json").read_text()
)
SECRETS = ("hunter2-real-looking", "Winter2026!", "decoy-pass")
USERNAMES = ("admin", "backup", "svc-backup", "mario.rossi")


def _as_handler_json(record: dict[str, Any]) -> bytes:
    """What WebhookHandler sends with data {"message": "%(message)s"} and a JSON header."""
    return json.dumps({"message": json.dumps(record, sort_keys=True)}).encode()


def _parse(record: dict[str, Any]) -> list[EventIn]:
    return OpenCanaryCollector().parse_push(_as_handler_json(record))


def _one(name: str) -> EventIn:
    (event,) = _parse(RECORDS[name])
    return event


# --- bodies --------------------------------------------------------------------------


def test_json_form_and_bare_bodies_parse_the_same() -> None:
    record = RECORDS["ssh_login"]
    message = json.dumps(record, sort_keys=True)
    bodies = [
        _as_handler_json(record),
        urllib.parse.urlencode({"message": message}).encode(),  # no JSON header: form body
        message.encode(),  # a handler configured to send the record itself
        json.dumps({"message": record}).encode(),  # data mapping left as an object
    ]
    parsed = [OpenCanaryCollector().parse_push(b) for b in bodies]
    assert all(p == parsed[0] for p in parsed)
    assert parsed[0][0].type == "opencanary.ssh.login_attempt"


@pytest.mark.parametrize(
    ("body", "code"),
    [
        (b"\xff\xfe", "not_opencanary"),
        (b"[1, 2]", "not_opencanary"),
        (b'{"message": "not json"}', "not_opencanary"),
        (b'{"message": "{\\"logtype\\": \\"x\\"}"}', "not_opencanary"),
        (json.dumps([RECORDS["boot"]] * 101).encode(), "too_many_records"),
    ],
)
def test_bad_bodies_are_rejected_with_a_code(body: bytes, code: str) -> None:
    with pytest.raises(PayloadError) as exc:
        OpenCanaryCollector().parse_push(body)
    assert exc.value.code == code


# --- mapping -------------------------------------------------------------------------


def test_ssh_login_attempt() -> None:
    event = _one("ssh_login")
    assert event.category == "honeypot"
    assert event.type == "opencanary.ssh.login_attempt"
    assert event.actor == "203.0.113.50"
    assert event.target == "canary-lan-1"
    assert event.observed_at == datetime(2026, 11, 22, 10, 15, 30, 123456, tzinfo=UTC)
    assert event.attributes["logtype"] == 4002
    assert event.attributes["dst_port"] == 22
    assert event.attributes["logdata"]["REMOTEVERSION"] == "SSH-2.0-libssh_0.9.6"
    assert event.severity >= 70


def test_severity_orders_intent() -> None:
    assert _one("honeycred").severity > _one("internal_smb").severity >= _one("ssh_login").severity
    assert _one("ssh_login").severity > _one("http_get").severity
    assert _one("honeycred").attributes["honeycred"] is True
    assert _one("honeycred").attributes["decoy_credential"] is True  # fires the engine trigger


def test_startup_message_is_a_sign_of_life_not_an_event() -> None:
    assert _parse(RECORDS["boot"]) == []


def test_module_error_is_a_system_event() -> None:
    event = _one("base_error")
    assert event.category == "system"
    assert event.type == "opencanary.base.error"
    assert event.actor is None


def test_unknown_logtype_is_kept() -> None:
    event = _one("unknown")
    assert (event.category, event.type) == ("honeypot", "opencanary.unknown")
    assert event.attributes["logtype"] == 31337


def test_every_documented_logtype_has_a_valid_type() -> None:
    for logtype in LOGTYPES:
        record = dict(RECORDS["ssh_login"], logtype=logtype, logdata={})
        for event in _parse(record):
            assert event.type.startswith("opencanary.")


# --- personal data -------------------------------------------------------------------


def test_passwords_are_never_kept() -> None:
    for name in RECORDS:
        for event in _parse(RECORDS[name]):
            dumped = event.model_dump_json()
            assert not any(secret in dumped for secret in SECRETS), name
            assert "PASSWORD" not in dumped


def test_usernames_only_as_personal_fields() -> None:
    ssh = _one("ssh_login")
    assert ssh.personal == {"username": "admin"}
    smb = _one("internal_smb")
    assert smb.personal == {"username": "mario.rossi"}
    for event in (ssh, smb):
        assert "admin" not in json.dumps(event.attributes)
        assert "mario.rossi" not in json.dumps(event.attributes)


def test_no_ip_outside_actor() -> None:
    for name in RECORDS:
        for event in _parse(RECORDS[name]):
            rest = json.dumps(event.attributes) + str(event.target)
            for ip in ("192.0.2.9", "198.51.100.77", "203.0.113.50", "192.0.2.44"):
                assert ip not in rest, name


def test_raw_bodies_are_not_stored_by_default() -> None:
    assert OpenCanaryCollector.default_store_raw is False


# --- end to end ----------------------------------------------------------------------


def test_end_to_end_pseudonymizes_usernames(ingest_client: TestClient) -> None:
    rt = runtime_of(ingest_client)
    for name in ("ssh_login", "ftp_login", "internal_smb", "boot"):
        response = ingest_client.post(
            "/ingest/canary",
            content=_as_handler_json(RECORDS[name]),
            headers={"Authorization": f"Bearer {SECRET}", "Content-Type": "application/json"},
        )
        assert response.status_code == 202, name
    rows = run_sql(
        rt.settings,
        text("SELECT type, actor, actor_internal, attributes FROM event ORDER BY type"),
    )
    dumped = json.dumps([list(r) for r in rows], default=str)
    assert not any(u in dumped for u in USERNAMES)
    assert not any(s in dumped for s in SECRETS)
    by_type = {r[0]: r for r in rows}
    smb = by_type["opencanary.smb.file_open"]
    assert smb[2]  # internal source hitting the canary
    attrs = smb[3] if isinstance(smb[3], dict) else json.loads(smb[3])
    assert len(attrs["username_pseudonym"]) == 24


def test_pseudonyms_are_stable_and_distinct(ingest_client: TestClient) -> None:
    rt = runtime_of(ingest_client)
    pseudonym = rt.ingest.pseudonymize
    site = rt.site_ids["default"]
    assert pseudonym(site, "username", "admin") == pseudonym(site, "username", "admin")
    assert pseudonym(site, "username", "admin") != pseudonym(site, "username", "root")
    assert pseudonym(site, "username", "admin") != pseudonym("other-site", "username", "admin")


def test_bare_record_push(ingest_client: TestClient) -> None:
    assert push(ingest_client, "canary", RECORDS["boot"]).status_code == 202


@pytest.mark.parametrize(
    "personal",
    [{"Bad Name": "x"}, {"username": "x" * 257}, {f"k{i}": "v" for i in range(5)}],
)
def test_personal_field_is_validated(personal: dict[str, str]) -> None:
    with pytest.raises(ValidationError, match="personal"):
        EventIn(
            category="honeypot",
            type="opencanary.x",
            observed_at=datetime.now(UTC),
            personal=personal,
        )


def test_setup_over_https_says_how_to_trust_the_certificate() -> None:
    plugin = OpenCanaryCollector()
    plain = plugin.setup("http://192.0.2.50:8088/ingest/canary", "tok", {})
    secure = plugin.setup("https://192.0.2.50:8088/ingest/canary", "tok", {})
    assert len(secure) == len(plain) + 1
    note = secure[-1]
    assert note.kind == "note"
    assert '"verify": "/etc/opencanaryd/seetact.crt"' in note.content
    # The handler block itself is unchanged: verify is only needed with seetact's own
    # certificate, and a wrong path would break a working setup.
    assert secure[0].content.replace("https", "http") == plain[0].content
