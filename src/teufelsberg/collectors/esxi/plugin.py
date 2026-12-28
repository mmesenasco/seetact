# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""VMware ESXi over syslog: the hypervisor opened up, root sign-ins, logging switched off.

ESXi sends its logs (hostd, sshd, shell, audit records) as syslog. Only the messages
matched below become events; everything else is filtered and counted:
- **access opened:** SSH or the ESXi Shell enabled, lockdown mode disabled (hostd
  audit events ``esx.audit.ssh.enabled``, ``esx.audit.shell.enabled``,
  ``esx.audit.lockdownmode.disabled`` and their messages);
- **sign-ins over SSH:** accepted and failed (sshd);
- **defences switched off,** from commands typed in the shell (shell.log): the
  host firewall, ``execInstalledOnly``, audit records, the syslog configuration;
- **virtual machines stopped from the shell,** one event per command line, marked
  ``mass_stop`` when the line loops over every VM: ransomware on ESXi powers VMs off
  before encrypting their disks;
- **virtual machines powered off,** one event per VM, from hostd's vSphere event
  (``<vm> on <host> in <datacenter> is powered off``), however they were stopped: a
  loop typed once in the shell stops many VMs but logs one command line.

Detection stays in the host's own logs (ADR 0025): this reads what ESXi records.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, ClassVar, Literal

from teufelsberg.plugins.api import (
    NO_OPTIONS,
    CollectorPlugin,
    EventIn,
    SetupStep,
    SyslogMessage,
    clean_hostname,
    redact_ips,
)
from teufelsberg.plugins.ssh import ssh_routine

# A host logs constantly (hostd, vmkernel): a day without any message means the
# forwarding stopped.
FRESHNESS_S = 24 * 3600
MAX_TEXT = 200

# (pattern on the message, type suffix, change, severity)
ACCESS: tuple[tuple[re.Pattern[str], str, int], ...] = (
    (
        re.compile(
            r"esx\.audit\.ssh\.enabled|\bSSH (?:access )?for the host \S{1,253} has been enabled",
            re.I,
        ),
        "ssh_enabled",
        60,
    ),
    (
        re.compile(
            r"esx\.audit\.shell\.enabled|ESXi Shell for the host \S{1,253} has been enabled", re.I
        ),
        "shell_enabled",
        60,
    ),
    (
        re.compile(
            r"esx\.audit\.lockdownmode\.disabled|lockdown_mode_exit|"
            r"Administrator access to the host \S{1,253} has been enabled|"
            r"\bhas exited lockdown mode\b",
            re.I,
        ),
        "lockdown_disabled",
        70,
    ),
)
# Commands typed in the shell that switch a defence off: (pattern, suffix, severity).
TAMPERING: tuple[tuple[re.Pattern[str], str, int], ...] = (
    (
        re.compile(r"execInstalledOnly\s+-v\s+(FALSE|0)\b", re.I),
        "exec_installed_only_disabled",
        80,
    ),
    (
        re.compile(r"network\s+firewall\s+set\s+.*--enabled[ =](false|0)\b", re.I),
        "firewall_disabled",
        65,
    ),
    (
        re.compile(
            r"auditrecords\s+(local|remote)\s+disable|auditrecords\b.*--enabled[ =](false|0)\b",
            re.I,
        ),
        "audit_records_disabled",
        70,
    ),
    (
        re.compile(r"system\s+syslog\s+(config\s+set|reload)|Syslog\.global\.logHost", re.I),
        "syslog_changed",
        50,
    ),
)
VM_STOP = re.compile(r"vim-cmd\s+vmsvc/power\.(off|shutdown)|esxcli\s+vm\s+process\s+kill", re.I)
# A stop command fed by the list of every VM: one line that stops them all.
VM_LIST = re.compile(r"vim-cmd\s+vmsvc/getallvms|esxcli\s+vm\s+process\s+list", re.I)
# hostd's vSphere event VmPoweredOffEvent: "<vm> on <host> in <datacenter> is powered off".
VM_POWERED_OFF = re.compile(
    r"\bEvent \d{1,10} : (.{1,200}?) on \S{1,253} in \S{1,200} is powered off\b"
)
SSH_OK = re.compile(
    r"Accepted (?:password|keyboard-interactive/pam|publickey) for (\S{1,64}) from (\S{1,64})"
)
SSH_FAIL = re.compile(
    r"(?:Failed (?:password|keyboard-interactive/pam) for (?:invalid user )?(\S{1,64})"
    r"|Invalid user (\S{1,64})) from (\S{1,64})"
)
# "[root]: esxcli ...", after the "shell[pid]:" tag when the header was not recognised.
SHELL_USER = re.compile(
    r"^(?:\S{1,64}\s+\S{1,253}\s+shell(?:\[\d{1,10}\])?:\s*)?\[(\S{1,64})\]:\s?"
)


def _clean(value: Any) -> str:
    return redact_ips(str(value))[:MAX_TEXT]


def _ip(value: str) -> str | None:
    try:
        address = ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return None
    return None if address.is_loopback or address.is_unspecified else address.compressed


def _command(text: str) -> str:
    """The command without the ``[user]:`` prefix: the user goes to identity."""
    return _clean(SHELL_USER.sub("", text, count=1).strip())


def _host(message: SyslogMessage) -> str | None:
    if not message.hostname:
        return None
    return _ip(message.hostname) or clean_hostname(message.hostname)


def _event(message: SyslogMessage, suffix: str, severity: int, **kw: Any) -> EventIn:
    return EventIn(
        category=kw.pop("category", "system"),
        type=f"esxi.{suffix}",
        observed_at=datetime.now(UTC),
        severity=severity,
        target=_host(message),
        **kw,
    )


def build(message: SyslogMessage) -> list[EventIn]:
    text = message.message
    for pattern, suffix, severity in ACCESS:
        if pattern.search(text):
            return [
                _event(
                    message,
                    suffix,
                    severity,
                    attributes={"change": "hypervisor_access_opened"},
                )
            ]
    powered_off = VM_POWERED_OFF.search(text)
    if powered_off and (message.app_name or "").lower().startswith("hostd"):
        return [
            _event(
                message,
                "vm_powered_off",
                10,  # one VM: routine; many on one host is the pattern
                attributes={"change": "vm_powered_off", "vm": _clean(powered_off.group(1))},
            )
        ]
    ok = SSH_OK.search(text)
    if ok:
        return [
            _event(
                message,
                "ssh_login",
                30,
                category="authentication",
                actor=_ip(ok.group(2)),
                attributes={"outcome": "success"},
                identity={"account": ok.group(1)},
            )
        ]
    failed = SSH_FAIL.search(text)
    if failed:
        return [
            _event(
                message,
                "ssh_login_failed",
                25,
                category="authentication",
                actor=_ip(failed.group(3)),
                attributes={"outcome": "failure"},
                personal={"username": failed.group(1) or failed.group(2)},
            )
        ]
    from_shell = message.app_name is None or message.app_name.lower().startswith("shell")
    shell_user = SHELL_USER.match(text) if from_shell else None
    if shell_user:  # a command typed in the ESXi Shell or over SSH
        identity = {"account": shell_user.group(1)}
        for pattern, suffix, severity in TAMPERING:
            if pattern.search(text):
                return [
                    _event(
                        message,
                        suffix,
                        severity,
                        attributes={"sensor_state": "tampered", "command": _command(text)},
                        identity=identity,
                    )
                ]
        if VM_STOP.search(text):
            attributes: dict[str, Any] = {
                "change": "vm_stopped_from_shell",
                "command": _command(text),
            }
            mass = bool(VM_LIST.search(text))
            if mass:
                attributes["mass_stop"] = True
            return [
                _event(
                    message,
                    "vm_stopped_from_shell",
                    70 if mass else 45,
                    attributes=attributes,
                    identity=identity,
                )
            ]
    return []  # filtered: not a security event


class EsxiCollector(CollectorPlugin):
    name: ClassVar[str] = "esxi"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull", "syslog"]] = "syslog"
    source_class: ClassVar[str] = "hypervisor"
    device_product: ClassVar[tuple[str, str] | None] = ("VMware", "ESXi")
    normalized_attributes: ClassVar[frozenset[str] | None] = frozenset(
        {"change", "outcome", "sensor_state", "user"}
    )
    default_store_raw: ClassVar[bool] = False
    title: ClassVar[str] = "VMware ESXi"
    tagline: ClassVar[str] = "SSH or shell on, lockdown off, root sign-ins"
    summary: ClassVar[str] = (
        "SSH or the shell enabled, lockdown mode disabled, root sign-ins, defences switched "
        "off and VMs stopped from the shell, from ESXi hosts over syslog."
    )

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        return FRESHNESS_S

    def parse_syslog(
        self, message: SyslogMessage, options: Mapping[str, Any] = NO_OPTIONS
    ) -> list[EventIn]:
        return build(message)

    def unread(self, message: SyslogMessage, options: Mapping[str, Any] = NO_OPTIONS) -> bool:
        """Only ``sshd``: a host's other programs write thousands of routine lines."""
        name = (message.app_name or "").rsplit("/", 1)[-1].lower()
        return name.startswith("sshd") and not ssh_routine(message.message)

    def setup(self, url: str, token: str, options: Mapping[str, Any]) -> list[SetupStep]:
        return [
            SetupStep(
                title="Send the host's logs to seetact",
                kind="command",
                content=(
                    'esxcli system syslog config set --loghost="tcp://<seetact>:5514"\n'
                    "esxcli network firewall ruleset set --ruleset-id=syslog --enabled=true\n"
                    "esxcli system syslog reload"
                ),
            ),
            SetupStep(
                title="Recommended: turn on audit records",
                kind="command",
                content=(
                    "esxcli system auditrecords local enable\n"
                    "esxcli system auditrecords remote enable\n"
                    "esxcli system syslog reload"
                ),
            ),
            SetupStep(
                title="Allow the sender",
                kind="note",
                content=(
                    "Add each host's address (as seetact sees it) to this source's "
                    "senders, or its certificate when you use TLS (ssl://<seetact>:6514). "
                    "With vCenter, configure every host: vCenter does not forward host logs."
                ),
            ),
        ]
