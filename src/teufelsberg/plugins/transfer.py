# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Data-transfer tools (rclone, MEGA clients, WinSCP and similar) by executable name.

Static reference data for plugins (ADR 0014: like ``plugins.rmm``, no access to the
core). The catalogue is written for seetact: each entry names the MITRE ATT&CK
technique and the source that reports the tool's use in data theft (attribution in
THIRD-PARTY-NOTICES.md). Starting such a tool is not an attack in itself: backups and
file transfers use them every day. Rules use the fact together with other signals
(ADR 0019).
"""

from __future__ import annotations

import functools
import json
import ntpath
from importlib import resources
from typing import Any

MAX_PATH = 1024


@functools.cache
def catalogue() -> dict[str, Any]:
    text = (resources.files("teufelsberg.plugins") / "data" / "transfer_tools.json").read_text(
        "utf-8"
    )
    data: dict[str, Any] = json.loads(text)
    return data


@functools.cache
def _files() -> dict[str, str]:
    out: dict[str, str] = {}
    for tool in catalogue()["tools"]:
        for name in tool["files"]:
            out.setdefault(name, tool["name"])
    return out


def _basename(path: object) -> str | None:
    if not isinstance(path, str) or not path.strip() or len(path) > MAX_PATH:
        return None
    return ntpath.basename(path.strip().strip('"')).lower() or None


def tool_for(image: object = None, original_file_name: object = None) -> str | None:
    """The transfer tool a started process is, or None.

    ``original_file_name`` (Sysmon's OriginalFileName, from the executable's version
    information) still names a tool that was renamed on disk.
    """
    files = _files()
    for name in (_basename(original_file_name), _basename(image)):
        if name and name in files:
            return files[name]
    return None
