"""Plugins declare which ATT&CK tactics they can report (the live display's kill chain)."""

from __future__ import annotations

from typing import ClassVar

import pytest

from teufelsberg.plugins.api import ATTACK_TACTICS
from teufelsberg.plugins.eve import NETWORK_TACTICS
from teufelsberg.plugins.registry import available_plugins, register

from .ingest_support import EchoCollector as EchoPlugin


def test_shipped_plugins_declare_what_they_report() -> None:
    plugins = available_plugins()
    assert plugins["wazuh"].reported_tactics == frozenset(ATTACK_TACTICS)
    assert plugins["veeam"].reported_tactics == frozenset({"impact"})
    for name in ("suricata", "opnsense"):  # what traffic shows, from ET rule metadata
        assert plugins[name].reported_tactics == NETWORK_TACTICS, name
        assert "persistence" not in plugins[name].reported_tactics
    for name in ("crowdsec", "fortigate", "opencanary", "webhook", "syslog-generic"):
        assert plugins[name].reported_tactics == frozenset(), name


def test_a_plugin_that_reports_tactics_must_set_the_attribute() -> None:
    class Bad(EchoPlugin):
        reported_tactics: ClassVar[frozenset[str]] = frozenset({"impact"})
        normalized_attributes: ClassVar[frozenset[str] | None] = frozenset({"user"})

    with pytest.raises(ValueError, match="attack_tactic"):
        register("bad-tactics", Bad)


def test_tactics_are_attack_names() -> None:
    class Odd(EchoPlugin):
        reported_tactics: ClassVar[frozenset[str]] = frozenset({"pwning"})
        normalized_attributes: ClassVar[frozenset[str] | None] = None

    with pytest.raises(ValueError, match="pwning"):
        register("odd-tactics", Odd)
