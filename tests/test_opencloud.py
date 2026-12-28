"""OpenCloud's audit stream (9.3 and later) over syslog.

The records follow the audit service's documentation and its source: the example and
the field table of ``services/audit/README.md`` (OpenCloud v9.3.0), the event catalog
of reva's ``pkg/audit`` (v3.1.0), the role change of the graph service and the login
records of the proxy. Invented names, RFC 5737 addresses.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from teufelsberg.collectors.opencloud.plugin import OpenCloudCollector
from teufelsberg.ingest.syslog import header
from teufelsberg.plugins.api import EventIn
from teufelsberg.plugins.registry import load_plugin

OUTSIDE = "203.0.113.7"
ALICE = "4c510ada-c86b-4815-8820-42cdf82c3d51"
ADMIN_ROLE = "71881883-1768-46bd-a24d-a356a2afdf7f"
USER_ROLE = "d7beeea8-8ff4-406b-8fb6-ab2dd81e6b11"


def record(name: str, outcome: str = "success", **fields: Any) -> str:
    base: dict[str, Any] = {
        "event.id": "019a3c1e-7b2f-7c4e-9a10-5d2f0e6b8a41",
        "event.name": f"opencloud.{name}",
        "event.code": "A001S",
        "schema_version": "1.0",
        "time": "2026-12-11T09:14:03.512Z",
        "outcome": outcome,
        "severity": "info",
        "tenant.id": "",
        "actor.type": "user",
        "client.address": OUTSIDE,
        "user_agent.original": "Mozilla/5.0",
        "target.type": "user",
        "target.id": ALICE,
        "service.name": "proxy",
        "service.version": "9.3.0",
        "ocsf.class_uid": 3002,
        "ocsf.activity_id": 1,
    }
    base.update(fields)
    return json.dumps(base)


def docker(body: str) -> str:
    """Docker's syslog log driver, RFC 5424."""
    return f"<30>1 2026-12-11T09:14:03Z cloud.example.org opencloud-audit 812 - - {body}"


def parse(raw: str) -> list[EventIn]:
    return OpenCloudCollector().parse_syslog(header.parse(raw.encode()))


def one(body: str) -> EventIn:
    (event,) = parse(docker(body))
    return event


LOGIN_FAILED = record(
    "auth.login",
    "failure",
    **{
        "outcome.reason": "invalid_credentials",
        "actor.name": "alice",
        "auth.method": "basic",
        "target.id": "alice",
        "target.name": "alice",
    },
)
LOGIN_OK = record(
    "auth.login", **{"actor.id": ALICE, "auth.method": "oidc", "target.name": "alice"}
)


def test_registered_as_a_syslog_identity_source() -> None:
    plugin = load_plugin("opencloud")
    assert plugin.mode == "syslog"
    assert plugin.source_class == "identity"


@pytest.mark.parametrize(
    "wrap",
    [docker, lambda b: f"<30>Dec 11 09:14:03 cloud opencloud-audit[812]: {b}", lambda b: b],
)
def test_a_failed_sign_in(wrap: Any) -> None:
    (event,) = parse(wrap(LOGIN_FAILED))
    assert event.type == "opencloud.signin.failure"
    assert event.category == "authentication"
    assert event.actor == OUTSIDE
    assert event.attributes["outcome"] == "failure"
    assert event.attributes["reason"] == "invalid_credentials"
    assert event.attributes["auth_method"] == "basic"
    assert event.personal == {"username": "alice"}
    assert "alice" not in json.dumps(event.attributes)


def test_a_sign_in_names_the_account_by_its_id() -> None:
    ok = one(LOGIN_OK)
    assert ok.type == "opencloud.signin.success"
    assert ok.identity == {"account": ALICE}
    assert ok.target == "cloud.example.org"


def test_accounts_passwords_and_roles() -> None:
    created = one(record("user.create", **{"service.name": "graph"}))
    assert created.attributes["change"] == "account_created"
    assert created.identity == {"account": ALICE}
    reset = one(record("user.password.reset"))
    assert (reset.type, reset.attributes["by"]) == ("opencloud.directory.password_changed", "reset")
    admin = one(record("app_role.assign", **{"change.after": {"app_role": ADMIN_ROLE}}))
    assert admin.type == "opencloud.directory.role_assigned"
    assert (admin.attributes["role"], admin.severity) == ("admin", 60)
    assert admin.identity == {"account": ALICE}
    assert (
        parse(docker(record("app_role.assign", **{"change.after": {"app_role": USER_ROLE}}))) == []
    )


def test_public_links_leave_no_path() -> None:
    link = record(
        "public_link.create",
        **{
            "actor.id": ALICE,
            "target.type": "file",
            "target.id": "f1a2b3c4$d5e6!7f8a",
            "target.name": "2027 prices.xlsx",
            "target.path": "/Offers/2027 prices.xlsx",
            "change.after": {"role": "viewer", "password": False},
        },
    )
    event = one(link)
    assert event.type == "opencloud.sharing.external_share"
    assert event.attributes == {
        "change": "external_share",
        "share": "public_link",
        "password": False,
    }
    assert event.identity == {"account": ALICE}
    sent = json.dumps(event.model_dump(mode="json"))
    assert "Offers" not in sent
    assert "prices" not in sent


def test_a_refused_admin_action() -> None:
    denied = record(
        "app_role.assign",
        "denied",
        **{"actor.id": ALICE, "outcome.reason": "permission_denied"},
    )
    event = one(denied)
    assert event.type == "opencloud.admin_action_denied"
    assert event.attributes["action"] == "app_role.assign"
    assert event.attributes["outcome"] == "denied"
    # a failed file operation is not an admin action
    assert parse(docker(record("file.download", "denied", **{"target.type": "file"}))) == []


@pytest.mark.parametrize(
    "body",
    [
        record("file.upload", **{"target.type": "file", "target.path": "/a.txt"}),
        record("share.create", **{"change.after": {"recipient_type": "user"}}),
        record("group.member.add"),
        record("auth.backchannel_logout"),
        record("user.create", "failure"),
        record("auth.login", **{"schema_version": "2.0"}),  # another major version
        json.dumps({"event.name": "opencloud.auth.login"}),  # no schema version
        '{"level":"info","service":"proxy","message":"request"}',  # a service's own log
        "plain text from another container",
        "{broken",
    ],
)
def test_everything_else_is_dropped(body: str) -> None:
    assert parse(docker(body)) == []


def test_the_setup_turns_the_stream_on() -> None:
    text = "\n".join(s.content for s in OpenCloudCollector().setup("", "", {}))
    assert "OC_AUDIT_ENABLED=true" in text
    assert "AUDIT_OUTPUT_STDOUT=true" in text
    assert "driver: syslog" in text
