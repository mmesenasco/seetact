# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""An event type in words a person reads; the tool's own name stays on hover."""

from __future__ import annotations

import pytest

from teufelsberg.plain import plain_type, plain_types


@pytest.mark.parametrize(
    ("raw", "said"),
    [
        ("suricata.web_application_attack", "Web application attack"),
        ("crowdsecurity/http-cve-probing", "HTTP CVE probing"),
        ("crowdsecurity/ssh-bf", "SSH brute force"),
        ("crowdsecurity/http-cve-2021-41773", "HTTP CVE-2021-41773"),
        ("probe", "Probe"),
        ("", ""),
        ("...", "..."),  # nothing to say in words: as the tool wrote it
    ],
)
def test_a_type_in_words(raw: str, said: str) -> None:
    assert plain_type(raw) == said


def test_two_tools_one_name() -> None:
    assert plain_types(["a.port_scan", "b/port-scan", None]) == ["Port scan"]


def test_a_request_from_outside_is_no_trojan_of_the_site() -> None:
    trojan = "suricata.a_network_trojan_was_detected"
    assert plain_type(trojan) == "A network trojan was detected"
    assert plain_type(trojan, request=True) == "Trojan-like request"
    assert plain_types([trojan, "a.port_scan"], [trojan]) == ["Trojan-like request", "Port scan"]
    assert plain_type("a.port_scan", request=True) == "Port scan"
