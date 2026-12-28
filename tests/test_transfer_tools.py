"""Data-transfer tools: the catalogue, seetact's Wazuh rules that report them and the
Wazuh mapping (ADR 0019; corr.transfer_tool_after_intrusion)."""

from __future__ import annotations

import json
import re
from typing import Any
from xml.etree import ElementTree

import pytest

from teufelsberg.collectors.wazuh.mapping import CHANGE_RULES
from teufelsberg.collectors.wazuh.plugin import WazuhCollector, rules_text
from teufelsberg.plugins import transfer
from teufelsberg.plugins.api import EventIn

from .test_wazuh import ALERTS

FILES = sorted(f for t in transfer.catalogue()["tools"] for f in t["files"])


def _one(alert: dict[str, Any]) -> EventIn:
    (event,) = WazuhCollector().parse_push(json.dumps(alert).encode())
    return event


# --- the catalogue ---------------------------------------------------------------------


def test_every_tool_names_its_technique_and_source() -> None:
    tools = transfer.catalogue()["tools"]
    assert {t["name"] for t in tools} >= {"Rclone", "MEGAsync", "WinSCP", "restic"}
    for tool in tools:
        assert tool["source"], tool["name"]
        assert tool["techniques"], tool["name"]
        assert all(re.fullmatch(r"T1(567|048|537)(\.\d{3})?", t) for t in tool["techniques"])
        assert tool["files"] == [f.lower() for f in tool["files"]]
    assert len(FILES) == len(set(FILES))  # one tool per executable name


@pytest.mark.parametrize(
    ("image", "original", "tool"),
    [
        (r"C:\Users\Public\rclone.exe", None, "Rclone"),
        (r"C:\Program Files\MEGAsync\MEGAsync.exe", None, "MEGAsync"),
        (r'"C:\Tools\WinSCP.com"', None, "WinSCP"),
        ("restic.exe", None, "restic"),
        (r"C:\ProgramData\svchelper.exe", "rclone.exe", "Rclone"),  # renamed on disk
        (r"C:\Windows\System32\notepad.exe", None, None),
        (r"C:\Tools\rclone.exe.bak", None, None),
        (None, None, None),
        ("x" * 5000 + r"\rclone.exe", None, None),  # longer than any real path
    ],
)
def test_tool_for(image: str | None, original: str | None, tool: str | None) -> None:
    assert transfer.tool_for(image, original) == tool


# --- seetact's Wazuh rules -------------------------------------------------------------


def _transfer_rules() -> list[ElementTree.Element]:
    root = ElementTree.fromstring(rules_text())  # noqa: S314 (our own shipped file)
    return [r for r in root.iter("rule") if r.findtext("group") == "transfer_tool,"]


def test_the_wazuh_rules_list_exactly_the_catalogue() -> None:
    rules = _transfer_rules()
    assert {r.get("id") for r in rules} == {"100730", "100731", "100732"} <= CHANGE_RULES
    for rule in rules:
        assert rule.get("level") == "5"  # below 7: forwarded by rule id only
        (field,) = rule.iter("field")
        listed = re.search(r"\(\?:((?:[a-z]+\\\.[a-z]+\|?)+)\)\$", field.text or "")
        assert listed, rule.get("id")
        names = sorted(n.replace("\\.", ".") for n in listed.group(1).split("|"))
        assert names == FILES, rule.get("id")


@pytest.mark.parametrize(
    ("field", "value", "matches"),
    [
        ("win.eventdata.image", r"C:\Users\Public\rclone.exe", True),
        ("win.eventdata.image", r"C:\Program Files\WinSCP\WinSCP.exe", True),
        ("win.eventdata.image", r"C:\Tools\myrclone.exe", False),
        ("win.eventdata.image", r"C:\Windows\System32\notepad.exe", False),
        ("win.eventdata.newProcessName", r"C:\Windows\System32\ftp.exe", True),
        ("win.eventdata.originalFileName", "rclone.exe", True),
        ("win.eventdata.originalFileName", "notrclone.exe", False),
    ],
)
def test_the_wazuh_rules_match_paths(field: str, value: str, matches: bool) -> None:
    patterns = [
        re.compile(f.text or "")
        for r in _transfer_rules()
        for f in r.iter("field")
        if f.get("name") == field
    ]
    assert patterns
    assert any(p.search(value) for p in patterns) is matches


# --- the Wazuh mapping -------------------------------------------------------------------


def test_a_renamed_tool_reported_by_sysmon() -> None:
    ev = _one(ALERTS["transfer_tool_sysmon"])
    assert ev.attributes["transfer_tool"] is True
    assert ev.attributes["transfer_tool_name"] == "Rclone"
    assert ev.attributes["attack_tactic"] == "exfiltration"
    assert ev.target == "192.0.2.10"
    assert ev.severity == 33


def test_a_tool_reported_by_windows_process_auditing() -> None:
    ev = _one(ALERTS["transfer_tool_4688"])
    assert ev.attributes["transfer_tool"] is True
    assert ev.attributes["transfer_tool_name"] == "WinSCP"
    assert ev.target == "192.0.2.12"


def test_a_tool_without_a_mitre_tag_still_reads_as_exfiltration() -> None:
    alert = json.loads(json.dumps(ALERTS["transfer_tool_4688"]))
    alert["rule"]["mitre"] = {}
    assert _one(alert).attributes["attack_tactic"] == "exfiltration"


def test_any_other_process_is_not_a_transfer_tool() -> None:
    alert = json.loads(json.dumps(ALERTS["transfer_tool_sysmon"]))
    alert["data"]["win"]["eventdata"] = {"image": r"C:\Windows\System32\notepad.exe"}
    assert "transfer_tool" not in _one(alert).attributes
