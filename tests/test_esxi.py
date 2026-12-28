"""VMware ESXi over syslog. Hand-written after the ESXi log formats (hostd, sshd,
shell.log); invented host names, RFC 5737 addresses."""

from __future__ import annotations

import pytest

from teufelsberg.collectors.esxi.plugin import EsxiCollector
from teufelsberg.ingest.syslog import header
from teufelsberg.plugins.api import EventIn
from teufelsberg.plugins.registry import load_plugin


def esx(app: str, text: str) -> str:
    return f"<166>1 2026-11-26T10:00:00.123Z esx01.example.org {app} - - - {text}"


SSH_ON = esx("Hostd", "Event 2843 : SSH for the host esx01.example.org has been enabled")
SSH_ON_AUDIT = esx("Hostd", "[Originator@6876 sub=Vimsvc.ha-eventmgr] esx.audit.ssh.enabled")
SHELL_ON = esx("Hostd", "Event 2844 : ESXi Shell for the host esx01.example.org has been enabled")
LOCKDOWN_OFF = esx("Hostd", "Host esx01.example.org in ha-datacenter has exited lockdown mode")
SSH = "<38>Nov 26 10:00:00 esx01 sshd[1234]: "
SSH_OK = SSH + "Accepted password for root from 203.0.113.7 port 50000 ssh2"
SSH_FAIL = SSH + "Failed password for invalid user oracle from 203.0.113.8 port 50001 ssh2"
EXEC = esx("shell[3456]", "[root]: esxcli system settings kernel set -s execInstalledOnly -v FALSE")
FIREWALL = esx("shell[3456]", "[root]: esxcli network firewall set --enabled false")
AUDIT = esx("shell[3456]", "[root]: esxcli system auditrecords local disable")
SYSLOG = esx(
    "shell[3456]", "[root]: esxcli system syslog config set --loghost=udp://198.51.100.9:514"
)
VM_OFF = esx("shell[3456]", "[root]: vim-cmd vmsvc/power.off 12")
VM_KILL = esx("shell[3456]", "[root]: esxcli vm process kill --type=force --world-id=1234")
VM_LOOP = esx(
    "shell[3456]",
    "[root]: for i in $(vim-cmd vmsvc/getallvms | awk '{print $1}'); "
    "do vim-cmd vmsvc/power.off $i; done",
)
POWERED_OFF = esx(
    "Hostd",
    "[Originator@6876 sub=Vimsvc.ha-eventmgr] Event 3120 : file-server-01 on "
    "esx01.example.org in ha-datacenter is powered off",
)
FAKE_POWERED_OFF = esx("shell[3456]", "[root]: echo Event 1 : x on y in z is powered off")
LS = esx("shell[3456]", "[root]: ls /vmfs/volumes")
NOISE = esx("Hostd", "[Originator@6876 sub=Libs] Task completed")
FAKE_SHELL = esx("Hostd", "[root]: esxcli network firewall set --enabled false")


def parse(raw: str) -> list[EventIn]:
    return EsxiCollector().parse_syslog(header.parse(raw.encode()))


def test_registered_as_a_syslog_hypervisor_source() -> None:
    plugin = load_plugin("esxi")
    assert plugin.mode == "syslog"
    assert plugin.source_class == "hypervisor"
    assert not plugin.default_store_raw


@pytest.mark.parametrize(
    ("raw", "kind", "severity"),
    [
        (SSH_ON, "esxi.ssh_enabled", 60),
        (SSH_ON_AUDIT, "esxi.ssh_enabled", 60),
        (SHELL_ON, "esxi.shell_enabled", 60),
        (LOCKDOWN_OFF, "esxi.lockdown_disabled", 70),
    ],
)
def test_access_opened(raw: str, kind: str, severity: int) -> None:
    [event] = parse(raw)
    assert event.type == kind
    assert event.severity == severity
    assert event.attributes == {"change": "hypervisor_access_opened"}
    assert event.target == "esx01.example.org"


def test_ssh_sign_ins() -> None:
    [ok] = parse(SSH_OK)
    assert ok.category == "authentication"
    assert ok.attributes["outcome"] == "success"
    assert ok.actor == "203.0.113.7"
    assert ok.identity == {"account": "root"}
    assert ok.target == "esx01"
    [failed] = parse(SSH_FAIL)
    assert failed.attributes["outcome"] == "failure"
    assert failed.personal == {"username": "oracle"}
    assert failed.identity == {}


@pytest.mark.parametrize(
    ("raw", "kind"),
    [
        (EXEC, "esxi.exec_installed_only_disabled"),
        (FIREWALL, "esxi.firewall_disabled"),
        (AUDIT, "esxi.audit_records_disabled"),
        (SYSLOG, "esxi.syslog_changed"),
    ],
)
def test_defences_switched_off(raw: str, kind: str) -> None:
    [event] = parse(raw)
    assert event.type == kind
    assert event.attributes["sensor_state"] == "tampered"
    assert event.identity == {"account": "root"}
    assert not event.attributes["command"].startswith("[root]")
    assert "198.51.100.9" not in event.attributes["command"]


@pytest.mark.parametrize("raw", [VM_OFF, VM_KILL])
def test_vms_stopped_from_the_shell(raw: str) -> None:
    [event] = parse(raw)
    assert event.type == "esxi.vm_stopped_from_shell"
    assert event.attributes["change"] == "vm_stopped_from_shell"
    assert "sensor_state" not in event.attributes
    assert "mass_stop" not in event.attributes
    assert event.severity == 45


def test_a_loop_over_every_vm_is_a_mass_stop() -> None:
    [event] = parse(VM_LOOP)
    assert event.attributes["mass_stop"] is True
    assert event.severity == 70
    assert event.identity == {"account": "root"}


def test_a_vm_powered_off_reported_by_hostd() -> None:
    [event] = parse(POWERED_OFF)
    assert event.type == "esxi.vm_powered_off"
    assert event.attributes == {"change": "vm_powered_off", "vm": "file-server-01"}
    assert event.severity == 10
    assert event.target == "esx01.example.org"


def test_only_hostd_reports_a_vm_powered_off() -> None:
    assert parse(FAKE_POWERED_OFF) == []  # typed in the shell, not a vSphere event


@pytest.mark.parametrize("raw", [LS, NOISE, FAKE_SHELL])
def test_other_messages_are_filtered(raw: str) -> None:
    assert parse(raw) == []


def test_shell_line_without_a_recognised_header() -> None:
    raw = (
        "<166>2026-11-26T10:00:00.123Z esx01.example.org shell[3456]: [root]: "
        "esxcli system settings kernel set -s execInstalledOnly -v FALSE"
    )
    [event] = parse(raw)
    assert event.type == "esxi.exec_installed_only_disabled"
    assert event.attributes["command"].startswith("esxcli")
