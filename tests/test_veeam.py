"""Veeam Backup & Replication over syslog. Hand-written after the Veeam Event Reference
(RFC 5424, ``instanceId`` in the structured data); invented names, RFC 5737 addresses."""

from __future__ import annotations

import pytest

from teufelsberg.collectors.veeam.plugin import VeeamCollector
from teufelsberg.ingest.syslog import header
from teufelsberg.plugins.api import EventIn, PayloadError
from teufelsberg.plugins.registry import load_plugin

ORIGIN = '[origin enterpriseId="31023"]'


def veeam(instance: int, params: str, text: str = "Veeam event", host: str = "vbr01") -> str:
    return (
        f"<14>1 2026-11-26T10:00:00Z {host} Veeam_MP - - "
        f"{ORIGIN}[categoryId=0 instanceId={instance} {params}] {text}"
    )


RESTORE_POINT = veeam(
    10050,
    'VmName="SRV-FILE" JobName="Daily" UserName="CORP\\\\mario" '
    'Description="Restore point for VM SRV-FILE has been deleted by user CORP\\\\mario."',
)
RETENTION = veeam(10050, 'VmName="SRV-FILE" JobName="Daily" UserName="SYSTEM"')
REPOSITORY = veeam(
    28200,
    'RepositoryName="NAS-01" VbrHostName="vbr01.example.org" '
    'Description="Backup repository NAS-01 has been deleted by user admin."',
)
FOUR_EYES = veeam(42401, 'UserFullInfo="name=\\"x\\" fullName=\\"CORP\\\\\\\\anna\\"\\""')
MALWARE = veeam(41600, 'VmName="SRV-DB" Description="Malware activity detected"')
JOB_SESSION = veeam(190, 'JobName="Daily" Description="Job Daily finished with Success"')


def parse(raw: str) -> list[EventIn]:
    return VeeamCollector().parse_syslog(header.parse(raw.encode()))


def test_registered_as_a_syslog_backup_source() -> None:
    plugin = load_plugin("veeam")
    assert plugin.mode == "syslog"
    assert plugin.source_class == "backup"
    assert not plugin.default_store_raw


def test_restore_point_deleted_by_a_person() -> None:
    [event] = parse(RESTORE_POINT)
    assert event.type == "veeam.restore_point_deleted"
    assert event.severity == 60
    assert event.attributes["change"] == "backup_tampered"
    assert event.attributes["vmname"] == "SRV-FILE"
    assert event.identity == {"account": "CORP\\mario"}
    assert event.target == "vbr01"
    assert "mario" not in str(event.attributes)  # the description names the user


def test_retention_is_filtered() -> None:
    assert parse(RETENTION) == []


def test_repository_deleted_user_from_description_and_target_from_server() -> None:
    [event] = parse(REPOSITORY)
    assert event.type == "veeam.repository_deleted"
    assert event.severity == 70
    assert event.identity == {"account": "admin"}
    assert event.target == "vbr01.example.org"


def test_protection_disabled_user_from_full_info() -> None:
    [event] = parse(FOUR_EYES)
    assert event.type == "veeam.four_eyes_disabled"
    assert event.attributes["change"] == "backup_protection_disabled"
    assert event.identity == {"account": "CORP\\anna"}


def test_malware_in_a_backup() -> None:
    [event] = parse(MALWARE)
    assert event.category == "malware"
    assert event.severity == 80
    assert event.attributes["attack_tactic"] == "impact"
    assert "change" not in event.attributes
    assert event.identity == {}


def test_tampering_alone_stays_below_level_four() -> None:
    # Approved choice: tampering is visible (60-70) but needs an intrusion to escalate.
    severities = [parse(raw)[0].severity for raw in (RESTORE_POINT, REPOSITORY, FOUR_EYES)]
    assert all(60 <= s <= 70 for s in severities)


def test_other_events_are_filtered() -> None:
    assert parse(JOB_SESSION) == []


def test_ip_target_kept_as_address() -> None:
    [event] = parse(RESTORE_POINT.replace(" vbr01 ", " 192.0.2.40 "))
    assert event.target == "192.0.2.40"


@pytest.mark.parametrize("raw", ["<13>1 2026-11-26T10:00:00Z host app - - - hello", "x"])
def test_not_veeam(raw: str) -> None:
    with pytest.raises(PayloadError) as err:
        parse(raw)
    assert err.value.code == "not_veeam"
