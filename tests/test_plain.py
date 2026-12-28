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
