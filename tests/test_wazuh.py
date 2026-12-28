"""Wazuh collector: alerts pushed by the ``custom-teufelsberg`` integration script."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, ClassVar
from xml.etree import ElementTree

import pytest
from starlette.testclient import TestClient

from teufelsberg.collectors.wazuh.mapping import (
    CHANGE_RULES,
    SENSOR_RULES,
    TACTIC_ORDER,
    WINDOWS_EVENT_TACTICS,
)
from teufelsberg.collectors.wazuh.plugin import (
    RULES_NAME,
    SCRIPT_NAME,
    WazuhCollector,
    rules_text,
    script_text,
)
from teufelsberg.plugins.api import EventIn, PayloadError

from .ingest_support import push

ALERTS: dict[str, Any] = {
    k: v
    for k, v in json.loads(
        (Path(__file__).parent / "fixtures" / "wazuh" / "alerts.json").read_text()
    ).items()
    if not k.startswith("_")
}


def _one(name: str) -> EventIn:
    (event,) = WazuhCollector().parse_push(json.dumps(ALERTS[name]).encode())
    return event


# --- bodies --------------------------------------------------------------------------


def test_one_alert_or_a_list_parse() -> None:
    one = WazuhCollector().parse_push(json.dumps(ALERTS["sshd_failed"]).encode())
    many = WazuhCollector().parse_push(json.dumps([ALERTS["sshd_failed"]] * 3).encode())
    assert len(one) == 1
    assert len(many) == 3
    assert many[0] == one[0]


@pytest.mark.parametrize(
    "body",
    [b"not json", b"{}", b'{"rule": {"id": "1"}}', json.dumps([{}] * 101).encode(), b"\xff"],
)
def test_bodies_that_are_not_alerts_are_refused(body: bytes) -> None:
    with pytest.raises(PayloadError) as exc:
        WazuhCollector().parse_push(body)
    assert exc.value.code in {"not_wazuh", "too_many_alerts"}


# --- mapping -------------------------------------------------------------------------


def test_a_windows_logon_failure() -> None:
    ev = _one("win_logon_failed")
    assert ev.category == "authentication"
    assert ev.type == "wazuh.60122"
    assert ev.attributes["outcome"] == "failure"
    assert ev.actor == "198.51.100.20"
    assert ev.target == "192.0.2.33"  # the agent's address: meets the firewall's view
    assert ev.personal == {"username": "mario.rossi"}  # an attempted name: a pseudonym
    assert ev.identity == {}
    assert ev.severity == 33  # level 5 of 15
    # Wazuh tags this rule T1531 (impact): a failed logon must not read as a late tactic
    assert "attack_tactic" not in ev.attributes


def test_a_successful_logon_names_the_account_for_the_response() -> None:
    ev = _one("win_logon_success")
    assert ev.attributes["outcome"] == "success"
    assert ev.identity == {"account": "mario.rossi"}
    assert set(ev.personal) == {"account_sid"}  # a pseudonym, for grouping only
    assert "attack_tactic" not in ev.attributes
    assert ev.observed_at.isoformat() == "2026-03-01T12:05:00+00:00"


def test_a_local_logon_has_no_actor() -> None:
    assert _one("win_logon_local").actor is None


def test_an_ssh_failure_from_a_linux_agent() -> None:
    ev = _one("sshd_failed")
    assert (ev.category, ev.attributes["outcome"], ev.actor) == (
        "authentication",
        "failure",
        "203.0.113.7",
    )
    assert ev.personal == {"username": "backup"}
    assert "full_log" not in json.dumps(ev.attributes)  # raw lines are not kept


def test_sensors_silenced_or_tampered_with() -> None:
    cleared = _one("log_cleared")
    assert cleared.attributes["sensor_state"] == "tampered"
    assert cleared.attributes["attack_tactic"] == "defense-evasion"
    assert _one("defender_rtp_disabled").attributes["sensor_state"] == "disabled"
    gone = _one("agent_disconnected")
    assert gone.attributes["sensor_state"] == "disabled"
    assert gone.target == "192.0.2.40"  # the agent named in the manager's message
    assert gone.attributes["agent_name"] == "pc-07"


def test_the_account_sid_groups_one_account_across_events() -> None:
    sid = "S-1-5-21-1111111111-2222222222-3333333333-1109"
    created, granted, signed_in = (
        _one("user_created"),
        _one("admin_group_changed"),
        _one("helper_logon_remote"),
    )
    # names differ (sAMAccountName, distinguished name), the SID does not
    assert created.personal["account_sid"] == sid
    assert granted.personal["account_sid"] == sid
    assert signed_in.personal["account_sid"] == sid
    assert "account_sid" not in _one("win_logon_failed").personal  # the null SID
    assert "account_sid" not in json.dumps(created.attributes)


def test_a_remote_access_tool_installed_as_a_service() -> None:
    ev = _one("service_created")  # "Remote Helper", helper.exe: not in the catalogue
    assert "change" not in ev.attributes
    alert = json.loads(json.dumps(ALERTS["service_created"]))
    alert["data"]["win"]["eventdata"] = {
        "serviceName": "AnyDesk Service",
        "imagePath": '"C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe" --service',
    }
    (ev,) = WazuhCollector().parse_push(json.dumps(alert).encode())
    assert ev.attributes["change"] == "remote_access_installed"
    assert ev.attributes["remote_access_tool"] == "AnyDesk"
    alert["data"]["win"]["eventdata"] = {"serviceName": "ScreenConnect Client (1a2b3c4d)"}
    (ev,) = WazuhCollector().parse_push(json.dumps(alert).encode())
    assert ev.attributes["remote_access_tool"] == "ScreenConnect"


def test_privilege_changes() -> None:
    admin = _one("admin_group_changed")
    assert admin.attributes["change"] == "role_assigned"
    assert admin.identity == {"account": "Svc Helper"}
    created = _one("user_created")
    assert created.attributes["change"] == "account_created"
    assert created.identity == {"account": "svc-helper"}


def test_the_earliest_tactic_is_kept_when_wazuh_lists_several() -> None:
    assert _one("service_created").attributes["attack_tactic"] == "persistence"


def test_a_windows_event_without_mitre_gets_its_tactic_from_our_table() -> None:
    assert WINDOWS_EVENT_TACTICS["7045"] == "persistence"
    assert _one("no_mitre_service").attributes["attack_tactic"] == "persistence"


def test_web_attacks_malware_and_file_integrity() -> None:
    web = _one("web_attack")
    assert (web.category, web.actor, web.target) == ("network", "203.0.113.9", "192.0.2.80")
    assert "'1'='1" in web.attributes["description"] or "SQL" in web.attributes["description"]
    assert _one("malware").category == "malware"
    fim = _one("fim_changed")
    assert fim.category == "system"
    assert fim.severity == 47


def test_an_agent_without_a_fixed_address_is_named() -> None:
    assert _one("agent_any_ip").target == "laptop-09"


def test_every_tactic_is_in_attack_order() -> None:
    assert set(WINDOWS_EVENT_TACTICS.values()) <= set(TACTIC_ORDER)


def test_text_from_alerts_is_redacted_and_capped() -> None:
    alert = json.loads(json.dumps(ALERTS["web_attack"]))
    alert["rule"]["description"] = "attack from 203.0.113.99 " + "x" * 500
    (ev,) = WazuhCollector().parse_push(json.dumps(alert).encode())
    assert "203.0.113.99" not in ev.attributes["description"]
    assert len(ev.attributes["description"]) <= 200


def test_every_event_is_valid_for_the_engine() -> None:
    from teufelsberg.engine.model import MODEL_ATTRIBUTES

    declared = WazuhCollector.normalized_attributes or frozenset()
    for name in ALERTS:
        ev = _one(name)
        used = {k for k in ev.attributes if k in MODEL_ATTRIBUTES}
        assert used <= declared, name


def test_recovery_inhibited_is_a_late_tactic() -> None:
    ev = _one("recovery_inhibited")
    assert ev.attributes["attack_tactic"] == "impact"
    assert ev.severity == 80


# --- the seetact rules for Wazuh -----------------------------------------------------

POSITIVE = [
    "vssadmin.exe delete shadows /all /quiet",
    'C:\\Windows\\System32\\vssadmin.exe" Delete Shadows /For=C: /Quiet',
    "vssadmin resize shadowstorage /for=c: /on=c: /maxsize=401MB",
    "wmic shadowcopy delete /nointeractive",
    "WMIC.exe  SHADOWCOPY DELETE",
    'powershell -c "Get-WmiObject Win32_Shadowcopy | ForEach-Object {$_.Delete();}"',
    "powershell Get-CimInstance Win32_ShadowCopy | Remove-CimInstance",
    "wbadmin delete catalog -quiet",
    "wbadmin.exe DELETE SYSTEMSTATEBACKUP -keepVersions:0",
    "bcdedit /set {default} recoveryenabled No",
    "bcdedit.exe /set {default} bootstatuspolicy ignoreallfailures",
]
NEGATIVE = [
    "vssadmin list shadows",
    "vssadmin create shadow /for=C:",
    "wmic shadowcopy list brief",
    "wbadmin start backup -backupTarget:E: -include:C:",
    "bcdedit /enum",
]


def _patterns(group: str = "recovery_inhibited") -> list[re.Pattern[str]]:
    root = ElementTree.fromstring(rules_text())  # noqa: S314 (our own shipped file)
    out = []
    for rule in root.iter("rule"):
        if f"{group}," != rule.findtext("group"):
            continue
        for field in rule.iter("field"):
            assert field.get("type") == "pcre2"
            out.append(re.compile(field.text or ""))
    return out


def test_the_rule_file_is_valid_and_numbered_in_the_local_range() -> None:
    root = ElementTree.fromstring(rules_text())  # noqa: S314 (our own shipped file)
    ids = [int(r.get("id", "0")) for r in root.iter("rule")]
    assert len(ids) == len(set(ids)) == 15
    assert all(100000 <= i <= 120000 for i in ids)
    assert {m.text for m in root.iter("id")} == {"T1490", "T1567.002", "T1048", "T1059.001"}
    groups = {r.findtext("group") for r in root.iter("rule")}
    assert groups == {
        "recovery_inhibited,",
        "transfer_tool,",
        "execution_encoded,",
    }  # every rule says what it is
    assert len(_patterns()) == 10


@pytest.mark.parametrize("command", POSITIVE)
def test_recovery_inhibition_commands_match(command: str) -> None:
    assert any(p.search(command) for p in _patterns()), command


@pytest.mark.parametrize("command", NEGATIVE)
def test_ordinary_commands_do_not_match(command: str) -> None:
    assert not any(p.search(command) for p in _patterns()), command


# --- setup and the integration script ------------------------------------------------


def test_setup_gives_the_script_and_the_ossec_blocks() -> None:
    steps = WazuhCollector().setup("https://tb.example.test/ingest/wazuh", "tok-123", {})
    text = "\n".join(s.content for s in steps)
    assert script_text() in text
    assert text.count("<integration>") == 3
    assert "<level>7</level>" in text
    assert "authentication_failed" in text
    rule_ids = sorted({*SENSOR_RULES, *CHANGE_RULES}, key=int)
    assert ",".join(rule_ids) in text  # the sensor and change rules, in sync
    assert "tok-123" in text
    assert "https://tb.example.test/ingest/wazuh" in text
    assert any(s.filename == SCRIPT_NAME for s in steps)
    assert any(s.filename == RULES_NAME and s.content == rules_text() for s in steps)


class _Catch(BaseHTTPRequestHandler):
    received: ClassVar[list[tuple[str, bytes]]] = []

    def do_POST(self) -> None:
        length = int(self.headers["Content-Length"])
        _Catch.received.append((self.headers["Authorization"], self.rfile.read(length)))
        self.send_response(202)
        self.end_headers()

    def log_message(self, *args: Any) -> None:
        return None


def test_the_script_posts_the_alert_with_the_token(tmp_path: Path) -> None:
    script = tmp_path / SCRIPT_NAME
    script.write_text(script_text())
    alert = tmp_path / "alert.json"
    alert.write_text(json.dumps(ALERTS["sshd_failed"]))
    server = HTTPServer(("127.0.0.1", 0), _Catch)
    threading.Thread(target=server.handle_request, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}/ingest/wazuh"
    done = subprocess.run(  # noqa: S603 (our own script, fixed arguments)
        [sys.executable, "-I", str(script), str(alert), "tok-123", url],
        capture_output=True,
        timeout=20,
        check=False,
    )
    server.server_close()
    assert done.returncode == 0, done.stderr
    ((auth, body),) = _Catch.received
    assert auth == "Bearer tok-123"
    assert json.loads(body) == ALERTS["sshd_failed"]


def test_the_script_fails_loudly_on_a_refusal(tmp_path: Path) -> None:
    script = tmp_path / SCRIPT_NAME
    script.write_text(script_text())
    alert = tmp_path / "alert.json"
    alert.write_text("{}")
    done = subprocess.run(  # noqa: S603 (our own script, fixed arguments)
        [sys.executable, "-I", str(script), str(alert), "tok", "http://127.0.0.1:9/ingest/x"],
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert done.returncode != 0
    assert b"tok" not in done.stderr  # the token is never printed


# --- end to end ----------------------------------------------------------------------


def test_alerts_pushed_through_the_api(make_settings: Any, secret_file: Path) -> None:
    from teufelsberg.app import create_app

    settings = make_settings(
        sites=[{"name": "default", "internal_networks": ["192.0.2.0/24"]}],
        sources=[{"name": "wazuh", "plugin": "wazuh", "secret_file": secret_file}],
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        r = push(c, "wazuh", ALERTS["win_logon_failed"])
        assert r.status_code == 202, r.text
        assert r.json()["accepted"] == 1


def _hits_after(make_settings: Any, secret_file: Path, alerts: list[dict[str, Any]]) -> Any:
    """Push Wazuh alerts one engine step apart; the logged engine inputs."""
    from datetime import UTC, datetime, timedelta

    from sqlalchemy import select

    from teufelsberg.app import create_app
    from teufelsberg.db.models import EngineInput

    from .ingest_support import call, runtime_of

    settings = make_settings(
        sites=[{"name": "default", "internal_networks": ["192.0.2.0/24"]}],
        sources=[{"name": "wazuh", "plugin": "wazuh", "secret_file": secret_file}],
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        service = runtime_of(c).engine_service
        assert service is not None
        for i, alert in enumerate(alerts):
            assert push(c, "wazuh", alert).status_code == 202
            now = datetime.now(UTC) + timedelta(minutes=i)
            call(c, lambda now=now: service.step(now))

        async def rows() -> list[EngineInput]:
            async with runtime_of(c).sessionmaker() as s:
                q = select(EngineInput).where(EngineInput.kind == "event").order_by(EngineInput.seq)
                return list((await s.execute(q)).scalars())

        return call(c, rows)


def test_a_new_admin_account_used_from_outside_raises_both_account_rules(
    make_settings: Any, secret_file: Path
) -> None:
    """Three Wazuh alerts about one account, named three ways: the SID ties them."""
    from teufelsberg.engine.pipeline import CORRELATION_SOURCE

    names = ("user_created", "admin_group_changed", "helper_logon_remote")
    inputs = _hits_after(make_settings, secret_file, [ALERTS[n] for n in names])
    users = {
        r.payload["attributes"].get("user")
        for r in inputs
        if r.payload["source_id"] != CORRELATION_SOURCE
    }
    assert len(users) == 1  # one pseudonym, never a name
    assert "svc" not in str(users).lower()
    hits = sorted(r.payload["type"] for r in inputs if r.payload["source_id"] == CORRELATION_SOURCE)
    assert hits == ["corr.admin_granted_then_signin", "corr.new_account_then_remote_signin"]


def test_anydesk_installed_after_rdp_from_outside(make_settings: Any, secret_file: Path) -> None:
    from teufelsberg.engine.pipeline import CORRELATION_SOURCE

    install = json.loads(json.dumps(ALERTS["service_created"]))
    install["data"]["win"]["eventdata"] = {
        "serviceName": "AnyDesk",
        "imagePath": '"C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe" --service',
    }
    inputs = _hits_after(make_settings, secret_file, [ALERTS["helper_logon_remote"], install])
    hits = [r.payload["type"] for r in inputs if r.payload["source_id"] == CORRELATION_SOURCE]
    assert hits == ["corr.remote_access_after_outside_signin"]


# --- encoded PowerShell (T1059.001) ---------------------------------------------------

ENCODED = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"


@pytest.mark.parametrize(
    "command",
    [
        f"powershell.exe -nop -w hidden -enc {ENCODED}",
        f'"C:\\Windows\\System32\\powershell.exe" -EncodedCommand {ENCODED}',
        f"pwsh -e {ENCODED}",
        f"powershell /ec {ENCODED}",
    ],
)
def test_encoded_powershell_matches(command: str) -> None:
    assert any(p.search(command) for p in _patterns("execution_encoded")), command


@pytest.mark.parametrize(
    "command",
    [
        "powershell -ExecutionPolicy Bypass -File C:\\scripts\\backup.ps1",
        "powershell -enc SQBFAFgA",  # too short to carry a payload
        f"notepad.exe -enc {ENCODED}",
        "powershell -Command Get-Service",
    ],
)
def test_ordinary_powershell_does_not_match(command: str) -> None:
    assert not any(p.search(command) for p in _patterns("execution_encoded")), command


def test_encoded_powershell_is_an_execution_detection() -> None:
    ev = _one("encoded_powershell")
    assert ev.attributes["attack_tactic"] == "execution"
    assert ev.severity == 67
    assert ev.target == "192.0.2.10"
