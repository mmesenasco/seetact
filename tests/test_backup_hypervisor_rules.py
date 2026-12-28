"""Backups and virtualization hosts tampered with after an intrusion (the ``site``
field and the rules that group by it): events from the real Veeam and ESXi plugins
through the pipeline."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from teufelsberg.collectors.esxi.plugin import EsxiCollector
from teufelsberg.collectors.veeam.plugin import VeeamCollector
from teufelsberg.engine.config import load_engine_config
from teufelsberg.engine.correlation.rules import load_rules
from teufelsberg.engine.model import EventSeen, SourceUpdate
from teufelsberg.engine.pipeline import Pipeline, corr_fields
from teufelsberg.ingest.syslog import header
from teufelsberg.plugins.api import EventIn

T0 = datetime(2026, 11, 2, 9, 0, tzinfo=UTC)
LIBRARY = load_rules(None)
VEEAM = (
    '<14>1 2026-11-26T10:00:00Z vbr01 Veeam_MP - - [origin enterpriseId="31023"]'
    '[categoryId=0 instanceId=28200 RepositoryName="NAS-01" UserName="admin"] deleted'
)
ESXI = (
    "<166>1 2026-11-26T10:00:00Z esx01 Hostd - - - "
    "Event 2843 : SSH for the host esx01 has been enabled"
)


def pipeline() -> Pipeline:
    p = Pipeline(load_engine_config(None), LIBRARY)
    for sid, klass in (("edr", "endpoint"), ("vbr", "backup"), ("esx", "hypervisor")):
        p.feed(SourceUpdate(at=T0, source_id=sid, name=sid, klass=klass))
    return p


def seen(ev: EventIn, source_id: str, at: datetime, event_id: str) -> EventSeen:
    return EventSeen(
        at=at,
        event_id=event_id,
        source_id=source_id,
        category=ev.category,
        type=ev.type,
        severity=ev.severity,
        actor=ev.actor,
        target=ev.target,
        attributes=dict(ev.attributes),
    )


def detection(at: datetime) -> EventSeen:
    return EventSeen(
        at=at,
        event_id="d1",
        source_id="edr",
        category="malware",
        type="edr.ransomware",
        severity=70,
        target="pc-07",
    )


def hits(p: Pipeline, *inputs: EventSeen) -> list[str]:
    return [
        a.input.type
        for inp in inputs
        for a in p.feed(inp)
        if isinstance(a.input, EventSeen) and a.input.category == "correlation"
    ]


def parsed(plugin: VeeamCollector | EsxiCollector, raw: str) -> EventIn:
    [event] = plugin.parse_syslog(header.parse(raw.encode()))
    return event


def test_every_event_of_a_site_shares_the_site_field() -> None:
    p = pipeline()
    a = corr_fields(p.engine, detection(T0))
    b = corr_fields(p.engine, seen(parsed(VeeamCollector(), VEEAM), "vbr", T0, "v1"))
    assert a["site"] == b["site"]


def test_repository_deleted_after_a_detection_on_another_machine() -> None:
    p = pipeline()
    tampered = seen(parsed(VeeamCollector(), VEEAM), "vbr", T0 + timedelta(hours=20), "v1")
    assert hits(p, detection(T0), tampered) == ["corr.backup_tampered_after_intrusion"]


def test_repository_deleted_without_an_intrusion_signal_is_no_finding() -> None:
    p = pipeline()
    tampered = seen(parsed(VeeamCollector(), VEEAM), "vbr", T0, "v1")
    assert hits(p, tampered) == []


def test_ssh_enabled_on_a_host_after_a_detection() -> None:
    p = pipeline()
    opened = seen(parsed(EsxiCollector(), ESXI), "esx", T0 + timedelta(hours=3), "x1")
    assert hits(p, detection(T0), opened) == ["corr.hypervisor_opened_after_intrusion"]
