"""Nextcloud's audit log over syslog.

No real log was available: the lines are built from Nextcloud's own source, the
message templates of the ``admin_audit`` app (stable31 to stable35) and the JSON
entry of ``LogDetails`` (``reqId``, ``level``, ``time``, ``remoteAddr``, ``user``,
``app``, ``method``, ``url``, ``message``, ``userAgent``, ``version``, ``data``), and
version 36's ``data.operation``. Invented names, RFC 5737 addresses.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from teufelsberg.collectors.nextcloud.plugin import NextcloudCollector
from teufelsberg.ingest.syslog import header
from teufelsberg.plugins.api import EventIn
from teufelsberg.plugins.registry import load_plugin

OUTSIDE = "203.0.113.7"


def entry(
    message: str,
    *,
    app: str = "admin_audit",
    remote: str = OUTSIDE,
    user: str = "--",
    operation: str | None = None,
    version: str = "33.0.12.1",
) -> str:
    data: dict[str, Any] = {"app": app}
    if operation is not None:
        data["operation"] = operation
    return json.dumps(
        {
            "reqId": "aB3dE5fG7hI9jK1lM3nO",
            "level": 1,
            "time": "2026-12-11T10:00:00+00:00",
            "remoteAddr": remote,
            "user": user,
            "app": app,
            "method": "POST",
            "url": "/login",
            "message": message,
            "userAgent": "Mozilla/5.0",
            "version": version,
            "data": data,
        }
    )


def rfc5424(body: str) -> str:
    """rsyslog forwarding with RSYSLOG_SyslogProtocol23Format."""
    return f"<14>1 2026-12-11T10:00:00.000Z cloud.example.org Nextcloud 812 - - {body}"


def rfc3164(body: str) -> str:
    return f"<14>Dec 11 10:00:00 cloud Nextcloud[812]: {body}"


def parse(raw: str) -> list[EventIn]:
    return NextcloudCollector().parse_syslog(header.parse(raw.encode()))


def one(message: str, **kw: Any) -> EventIn:
    (event,) = parse(rfc5424(entry(message, **kw)))
    return event


LOGIN_FAILED = 'Login failed: "admin"'
LOGIN_OK = 'Login successful: "mario.rossi"'
TWO_FACTOR = "Failed two factor attempt by user mario.rossi (Mario Rossi) with provider totp"


def test_registered_as_a_syslog_identity_source() -> None:
    plugin = load_plugin("nextcloud")
    assert plugin.mode == "syslog"
    assert plugin.source_class == "identity"
    assert not plugin.default_store_raw


@pytest.mark.parametrize("wrap", [rfc5424, rfc3164, lambda body: body])
def test_a_failed_sign_in_with_any_framing(wrap: Any) -> None:
    (event,) = parse(wrap(entry(LOGIN_FAILED)))
    assert event.type == "nextcloud.signin.failure"
    assert event.category == "authentication"
    assert event.actor == OUTSIDE
    assert event.attributes["outcome"] == "failure"
    assert event.personal == {"username": "admin"}  # an attempted name: a pseudonym
    assert "admin" not in json.dumps(event.attributes)


def test_sign_ins_and_second_factor() -> None:
    ok = one(LOGIN_OK)
    assert (ok.type, ok.attributes["outcome"]) == ("nextcloud.signin.success", "success")
    assert ok.identity == {"account": "mario.rossi"}
    assert ok.target == "cloud.example.org"
    refused = one(TWO_FACTOR)
    assert refused.type == "nextcloud.signin.mfa_denied"
    assert refused.attributes["mfa"] == "denied"
    assert refused.identity == {"account": "mario.rossi"}
    assert refused.severity == 40


def test_accounts_and_admin_rights() -> None:
    created = one('User created: "newhire"')
    assert created.attributes["change"] == "account_created"
    assert created.identity == {"account": "newhire"}
    password = one('Password of user "mario.rossi" has been changed')
    assert password.type == "nextcloud.directory.password_changed"
    admin = one('User "helper" added to group "admin"')
    assert admin.type == "nextcloud.directory.role_assigned"
    assert admin.attributes["change"] == "role_assigned"
    assert admin.severity == 60
    assert parse(rfc5424(entry('User "helper" added to group "sales"'))) == []


@pytest.mark.parametrize(
    ("to", "kind"),
    [
        ('via link with permissions "1"', "public_link"),
        ('to the email recipient "partner@example.org" with permissions "1"', "email"),
        ('to the remote user "bob@cloud.example.net" with permissions "19"', "remote_user"),
        ('to the remote group "ext@cloud.example.net" with permissions "1"', "remote_group"),
    ],
)
def test_shares_that_leave_the_organisation(to: str, kind: str) -> None:
    text = f'The folder "/Offers/2027 prices" with ID "4821" has been shared {to} (Share ID: 77)'
    event = one(text, user="mario.rossi")
    assert event.type == "nextcloud.sharing.external_share"
    assert event.attributes["share"] == kind
    assert event.attributes["item"] == "folder"
    assert event.identity == {"account": "mario.rossi"}
    sent = json.dumps(event.model_dump(mode="json"))
    assert "Offers" not in sent  # no path
    assert "partner@" not in sent  # no recipient


def test_inside_shares_files_and_logouts_are_dropped() -> None:
    for message in (
        'The file "/a.txt" with ID "1" has been shared to the user "bob" with permissions "1"'
        "  (Share ID: 2)",
        'File with id "12" accessed: "/mario.rossi/files/a.txt"',
        'File with id "12" written to: "/mario.rossi/files/a.txt"',
        "Logout occurred",
        'Login attempt: "mario.rossi"',
        "Successful two factor attempt by user mario.rossi (Mario Rossi) with provider totp",
    ):
        assert parse(rfc5424(entry(message))) == [], message


def test_the_core_login_line_is_not_counted_twice_but_brute_force_is_read() -> None:
    core = entry(f"Login failed: 'admin' (Remote IP: '{OUTSIDE}')", app="core")
    assert parse(rfc5424(core)) == []
    noticed = one(f'Bruteforce attempt from "{OUTSIDE}" detected for action "login".', app="core")
    assert noticed.type == "nextcloud.bruteforce_detected"
    assert noticed.actor == OUTSIDE
    assert noticed.attributes["action"] == "login"


def test_version_36_names_the_operation() -> None:
    failed = one(LOGIN_FAILED, operation="auth.login.failed", version="36.0.0.1")
    assert failed.type == "nextcloud.signin.failure"
    assert failed.attributes["nextcloud_version"] == "36.0.0.1"
    # a watched message under another operation is not trusted
    assert parse(rfc5424(entry(LOGIN_FAILED, operation="files.file.read"))) == []
    added = one('User "helper" added to group "admin"', operation="groups.member.added")
    assert added.attributes["change"] == "role_assigned"


@pytest.mark.parametrize(
    "body",
    [
        "not json at all",
        "{broken json",
        json.dumps(["a", "list"]),
        json.dumps({"app": "admin_audit"}),  # no message
        entry(LOGIN_FAILED, app="files"),
        entry('Login failed: "' + "x" * 300 + '"'),  # longer than an account name
    ],
)
def test_odd_lines_are_dropped(body: str) -> None:
    assert parse(rfc5424(body)) == []


def test_a_loopback_or_odd_address_is_no_actor() -> None:
    assert one(LOGIN_FAILED, remote="127.0.0.1").actor is None
    assert one(LOGIN_FAILED, remote="<script>").actor is None


def test_setup_names_the_audit_app_and_the_tag() -> None:
    steps = NextcloudCollector().setup("https://seetact.example", "", {})
    text = "\n".join(s.content for s in steps)
    assert "admin_audit" in text
    assert "'log_type_audit' => 'syslog'" in text
    assert "Nextcloud" in text
