# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Remote-access tools (RMM, remote desktop, tunnels) by executable and service name.

Static reference data for plugins (ADR 0014: like ``plugins.mapping``, no access to
the core). The catalogue is a filtered extract of LOLRMM (Apache-2.0, see
THIRD-PARTY-NOTICES.md), rebuilt with ``scripts/lolrmm.py``. Installing such a tool is
not an attack in itself: IT uses them every day. Rules use the fact together with
other signals (ADR 0019).
"""

from __future__ import annotations

import functools
import json
import ntpath
import re
from importlib import resources
from typing import Any

_EXE = re.compile(r"([^\\\"/]+\.exe)", re.I)


@functools.cache
def catalogue() -> dict[str, Any]:
    text = (resources.files("teufelsberg.plugins") / "data" / "rmm.json").read_text("utf-8")
    data: dict[str, Any] = json.loads(text)
    return data


@functools.cache
def _index() -> tuple[dict[str, str], dict[str, str], tuple[tuple[str, str], ...]]:
    files: dict[str, str] = {}
    services: dict[str, str] = {}
    prefixes: list[tuple[str, str]] = []
    for tool in catalogue()["tools"]:
        for name in tool["files"]:
            files.setdefault(name, tool["name"])
        for name in tool["services"]:
            if name.endswith("*"):
                prefixes.append((name[:-1], tool["name"]))
            else:
                services.setdefault(name, tool["name"])
    return files, services, tuple(prefixes)


def executable(path: str | None) -> str | None:
    """The executable a service image path or command line starts, lower case."""
    if not path:
        return None
    found = _EXE.search(path)
    return ntpath.basename(found.group(1)).strip().lower() if found else None


def tool_for(service_name: str | None = None, image_path: str | None = None) -> str | None:
    """The remote-access tool a Windows service belongs to, or None."""
    files, services, prefixes = _index()
    exe = executable(image_path)
    if exe and exe in files:
        return files[exe]
    if service_name:
        name = service_name.strip().lower()
        if name in services:
            return services[name]
        for prefix, tool in prefixes:
            if name.startswith(prefix):
                return tool
    return None
