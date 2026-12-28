"""Events parsed by the Wazuh, Microsoft 365, ESXi and Veeam collectors fire the rules
the coverage page says they feed (docs/correlation-coverage.md).

Each test starts from the collector's own fixtures, as the integration really sends
them, and checks a rule of the shipped library fires (and, where it matters, that a
near miss does not). FortiGate is in test_fortigate_correlation.py."""

from __future__ import annotations

import json
from typing import Any

from teufelsberg.collectors.m365.mapping import to_event
from teufelsberg.collectors.wazuh.plugin import WazuhCollector
from teufelsberg.engine.correlation.zones import SITE
from teufelsberg.plugins.api import EventIn

from . import test_esxi as esxi
from . import test_nextcloud as nextcloud
from . import test_opencloud as opencloud
from . import test_suricata as suricata
from . import test_veeam as veeam
from .collector_rules import fired, intrusion
from .test_m365 import RECORDS
from .test_wazuh import ALERTS


def _swap(data: Any, old: str, new: str) -> Any:
    return json.loads(json.dumps(data).replace(old, new))


# --- Wazuh (endpoint) --------------------------------------------------------------------


def wazuh(name: str, **swap: str) -> tuple[EventIn, str]:
    alert = ALERTS[name]
    for old, new in swap.items():
        alert = _swap(alert, old.replace("_", "."), new)
    (event,) = WazuhCollector().parse_push(json.dumps(alert).encode())
    return event, "endpoint"


def _from(address: str) -> dict[str, str]:
    return {"198_51_100_20": address}


def test_wazuh_failed_logons() -> None:
    burst = [wazuh("win_logon_failed") for _ in range(20)]
    assert "corr.authentication_failure_burst" in fired(burst)
    assert "corr.burst_then_success" in fired([*burst, wazuh("win_logon_success")])
    spread = [wazuh("win_logon_failed", **_from(f"198.51.100.{60 + i}")) for i in range(10)]
    assert "corr.distributed_failures_on_target" in fired(spread)


def test_wazuh_account_changes_then_a_sign_in() -> None:
    created = fired([wazuh("user_created"), wazuh("helper_logon_remote")])
    assert "corr.new_account_then_remote_signin" in created
    granted = fired([wazuh("admin_group_changed"), wazuh("helper_logon_remote")])
    assert "corr.admin_granted_then_signin" in granted


def test_wazuh_remote_access_tool_after_an_outside_sign_in() -> None:
    alert = json.loads(json.dumps(ALERTS["service_created"]))
    alert["data"]["win"]["eventdata"] = {"serviceName": "AnyDesk Service"}
    (tool,) = WazuhCollector().parse_push(json.dumps(alert).encode())
    steps = [wazuh("helper_logon_remote"), (tool, "endpoint")]
    assert "corr.remote_access_after_outside_signin" in fired(steps)


def test_wazuh_transfer_tool_after_an_intrusion() -> None:
    for name in ("transfer_tool_sysmon", "transfer_tool_4688"):
        assert "corr.transfer_tool_after_intrusion" in fired([intrusion(), wazuh(name)]), name
    nightly = [wazuh("transfer_tool_sysmon"), wazuh("transfer_tool_4688")]
    assert "corr.transfer_tool_after_intrusion" not in fired(nightly)  # no intrusion signal


def test_wazuh_three_tactics_on_one_machine() -> None:
    # all on 192.0.2.10: privilege escalation, persistence, impact
    steps = [wazuh("admin_group_changed"), wazuh("user_created"), wazuh("recovery_inhibited")]
    assert "corr.tactic_progression_on_asset" in fired(steps)
    # three tactics on 192.0.2.10, all below the severity that counts: a service
    # installed, a transfer tool started, Defender's real-time protection switched off
    moved = {"192_0_2_33": "192.0.2.10"}
    quiet = [
        wazuh("service_created"),
        wazuh("transfer_tool_sysmon"),
        wazuh("defender_rtp_disabled", **moved),
    ]
    assert "corr.tactic_progression_on_asset" not in fired(quiet)


def test_wazuh_and_suricata_tactics_on_one_machine() -> None:
    def ids(sid: int, tactic_id: str) -> tuple[EventIn, str]:
        record = {
            **suricata.ALERT,
            "src_ip": "192.0.2.33",  # the machine Wazuh reports on reaches out
            "dest_ip": "198.51.100.250",
            "app_proto": "tls",
            "alert": {
                **suricata.ALERT["alert"],
                "signature_id": sid,
                "severity": 1,
                "metadata": {"mitre_tactic_id": [tactic_id]},
            },
        }
        [event] = suricata.parse(suricata.syslog(record))
        return event, "ids"

    steps = [wazuh("log_cleared"), ids(2000001, "TA0011"), ids(2000002, "TA0008")]
    assert "corr.tactic_progression_on_asset" in fired(steps)


def test_wazuh_execution_after_a_sign_in_from_outside() -> None:
    steps = [wazuh("helper_logon_remote"), wazuh("encoded_powershell")]  # both on .10
    assert "corr.outside_signin_then_execution" in fired(steps)
    assert "corr.outside_signin_then_execution" not in fired([wazuh("encoded_powershell")])


def test_suricata_exploit_then_wazuh_execution_on_the_same_server() -> None:
    record = {
        **suricata.ALERT,
        "dest_ip": "192.0.2.10",  # the Wazuh agent's address; the alert names no host
        "dest_port": 443,
        "app_proto": "http",
        "alert": {
            **suricata.ALERT["alert"],
            "signature": "ET EXPLOIT Apache log4j RCE Attempt (CVE-2021-44228)",
            "category": "Attempted Administrator Privilege Gain",
            "severity": 1,
            "metadata": {"cve": ["CVE_2021_44228"]},
        },
    }
    [exploit] = suricata.parse(suricata.syslog(record))
    steps = [(exploit, "ids"), wazuh("encoded_powershell")]
    assert "corr.exploit_then_execution" in fired(steps)
    elsewhere = [(exploit, "ids"), wazuh("encoded_powershell", **{"192_0_2_10": "192.0.2.11"})]
    assert "corr.exploit_then_execution" not in fired(elsewhere)


def test_wazuh_sensor_silenced_then_activity_on_the_same_machine() -> None:
    steps = [wazuh("log_cleared"), wazuh("win_logon_failed")]  # both on 192.0.2.33
    assert "corr.sensor_disabled_then_activity" in fired(steps)


def test_wazuh_detection_and_c2_on_the_same_machine() -> None:
    malware, _ = wazuh("malware")  # on 192.0.2.33
    c2 = {
        "category": "network",
        "type": "suricata.alert",
        "severity": 80,
        "actor": "192.0.2.33",
        "actor_internal": True,
        "target": "198.51.100.250",
        "asset": "192.0.2.33",
        "site": SITE,
        "source_class": "ids",
        "attributes.c2_connection": True,
    }
    assert "corr.detection_then_c2" in fired([(malware, "endpoint"), c2])


# --- Microsoft 365 (identity) -------------------------------------------------------------


def m365(name: str, **swap: str) -> tuple[EventIn, str]:
    record = RECORDS[name]
    for old, new in swap.items():
        record = _swap(record, old, new)
    event = to_event(record)
    assert event is not None
    return event, "identity"


def test_m365_failed_sign_ins() -> None:
    burst = [m365("signin_failed_password") for _ in range(20)]
    assert "corr.authentication_failure_burst" in fired(burst)
    spread = [
        m365("signin_failed_password", **{"203.0.113.7": f"198.51.100.{60 + i}"}) for i in range(10)
    ]
    assert "corr.distributed_failures_on_target" in fired(spread)


def test_m365_mfa_fatigue() -> None:
    denials = [m365("signin_mfa_denied") for _ in range(3)]
    assert "corr.mfa_denials_burst" in fired(denials)
    assert "corr.mfa_fatigue_then_success" in fired([*denials, m365("signin_success")])


def test_m365_mail_rule_that_forwards_and_hides() -> None:
    assert "corr.mail_rule_forward_and_hide" in fired([m365("inbox_rule_forward_delete")])


def test_m365_account_changes_then_a_sign_in() -> None:
    granted = [m365("role_assigned"), m365("signin_success", **{"mario.rossi@": "helper@"})]
    assert "corr.admin_granted_then_signin" in fired(granted)
    created = [m365("user_added"), m365("signin_success", **{"mario.rossi@": "newhire@"})]
    assert "corr.new_account_then_remote_signin" in fired(created)


# --- Nextcloud (identity) ------------------------------------------------------------------


def cloud(message: str, **kw: Any) -> tuple[EventIn, str]:
    (event,) = nextcloud.parse(nextcloud.rfc5424(nextcloud.entry(message, **kw)))
    return event, "identity"


def test_nextcloud_failed_sign_ins() -> None:
    burst = [cloud(nextcloud.LOGIN_FAILED) for _ in range(20)]
    assert "corr.authentication_failure_burst" in fired(burst)
    assert "corr.burst_then_success" in fired([*burst, cloud(nextcloud.LOGIN_OK)])
    spread = [cloud(nextcloud.LOGIN_FAILED, remote=f"198.51.100.{60 + i}") for i in range(10)]
    assert "corr.distributed_failures_on_target" in fired(spread)


def test_nextcloud_second_factor_refused_then_a_sign_in() -> None:
    refused = [cloud(nextcloud.TWO_FACTOR) for _ in range(3)]
    assert "corr.mfa_denials_burst" in fired(refused)
    assert "corr.mfa_fatigue_then_success" in fired([*refused, cloud(nextcloud.LOGIN_OK)])


def test_nextcloud_account_changes_then_a_sign_in() -> None:
    admin = [
        cloud('User "helper" added to group "admin"'),
        cloud('Login successful: "helper"'),
    ]
    assert "corr.admin_granted_then_signin" in fired(admin)
    created = [cloud('User created: "newhire"'), cloud('Login successful: "newhire"')]
    assert "corr.new_account_then_remote_signin" in fired(created)


# --- OpenCloud (identity) -------------------------------------------------------------------


def oc(body: str) -> tuple[EventIn, str]:
    (event,) = opencloud.parse(opencloud.docker(body))
    return event, "identity"


def test_opencloud_failed_sign_ins() -> None:
    burst = [oc(opencloud.LOGIN_FAILED) for _ in range(20)]
    assert "corr.authentication_failure_burst" in fired(burst)
    assert "corr.burst_then_success" in fired([*burst, oc(opencloud.LOGIN_OK)])
    spread = [
        oc(opencloud.LOGIN_FAILED.replace(opencloud.OUTSIDE, f"198.51.100.{60 + i}"))
        for i in range(10)
    ]
    assert "corr.distributed_failures_on_target" in fired(spread)


def test_opencloud_account_changes_then_a_sign_in() -> None:
    role = {"change.after": {"app_role": opencloud.ADMIN_ROLE}}
    granted = [oc(opencloud.record("app_role.assign", **role)), oc(opencloud.LOGIN_OK)]
    assert "corr.admin_granted_then_signin" in fired(granted)
    created = [oc(opencloud.record("user.create")), oc(opencloud.LOGIN_OK)]
    assert "corr.new_account_then_remote_signin" in fired(created)


# --- ESXi (hypervisor) ----------------------------------------------------------------------


def host(raw: str) -> tuple[EventIn, str]:
    (event,) = esxi.parse(raw)
    return event, "hypervisor"


def test_esxi_ssh_failures() -> None:
    burst = [host(esxi.SSH_FAIL) for _ in range(20)]
    assert "corr.authentication_failure_burst" in fired(burst)
    success = host(esxi.SSH_OK.replace("203.0.113.7", "203.0.113.8"))
    assert "corr.burst_then_success" in fired([*burst, success])
    spread = [host(esxi.SSH_FAIL.replace("203.0.113.8", f"198.51.100.{60 + i}")) for i in range(10)]
    assert "corr.distributed_failures_on_target" in fired(spread)


def test_esxi_opened_after_an_intrusion() -> None:
    assert "corr.hypervisor_opened_after_intrusion" in fired([intrusion(), host(esxi.SSH_ON)])
    assert "corr.hypervisor_opened_after_intrusion" not in fired([host(esxi.SSH_ON)])


def test_esxi_defences_off_then_activity_on_the_same_host() -> None:
    # one host sends every line with the same syslog header, so the same name
    ssh_fail = esxi.esx(
        "sshd", "Failed password for invalid user oracle from 203.0.113.8 port 50001 ssh2"
    )
    steps = [host(esxi.FIREWALL), host(ssh_fail)]
    assert "corr.sensor_disabled_then_activity" in fired(steps)


def test_esxi_many_vms_powered_off_after_the_host_was_opened() -> None:
    def off(n: int) -> tuple[EventIn, str]:
        return host(esxi.POWERED_OFF.replace("file-server-01", f"vm-{n:02d}"))

    wave = [off(n) for n in range(6)]  # 20 s apart: two minutes
    assert "corr.many_vms_powered_off" in fired(wave)
    assert "corr.many_vms_powered_off" not in fired(wave[:4])
    assert "corr.vms_powered_off_after_access" in fired([host(esxi.SSH_ON), *wave])
    root = esxi.esx("sshd", "Accepted password for root from 203.0.113.7 port 50000 ssh2")
    assert "corr.vms_powered_off_after_access" in fired([host(root), *wave])
    assert "corr.vms_powered_off_after_access" not in fired(wave)


# --- Veeam (backup) -----------------------------------------------------------------------


def test_veeam_backup_tampered_after_an_intrusion() -> None:
    (deleted,) = veeam.parse(veeam.RESTORE_POINT)
    assert "corr.backup_tampered_after_intrusion" in fired([intrusion(), (deleted, "backup")])
    assert "corr.backup_tampered_after_intrusion" not in fired([(deleted, "backup")])
