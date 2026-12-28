# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Build the remote-access tool catalogue from a LOLRMM checkout.

LOLRMM (https://lolrmm.io, github.com/magicsword-io/LOLRMM) is Apache-2.0; the output
is a derived, filtered extract (tool names, executable names, Windows service names)
listed in THIRD-PARTY-NOTICES.md. Run it by hand when refreshing the catalogue:

    git clone --depth 1 https://github.com/magicsword-io/LOLRMM /tmp/lolrmm
    python scripts/lolrmm.py /tmp/lolrmm src/teufelsberg/plugins/data/rmm.json

Names that would match ordinary software are left out: Windows components, generic
installer or agent names, admin tools that are not remote-access software, and very
short names. A missed tool is a gap the rules page cannot show, so the list errs on the
side of specific names only, and the stop list is reviewed with each refresh.
"""

from __future__ import annotations

import json
import ntpath
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import yaml

STOP = frozenset(
    {
        # Windows components and built-in clients
        "dwm.exe",
        "mstsc.exe",
        "rdpclip.exe",
        "svchost.exe",
        "rundll32.exe",
        "msiexec.exe",
        "cmd.exe",
        "powershell.exe",
        "conhost.exe",
        # generic names any vendor uses
        "agent.exe",
        "setup.exe",
        "installshield setup.exe",
        "install.exe",
        "installer.exe",
        "update.exe",
        "updater.exe",
        "service.exe",
        "client.exe",
        "server.exe",
        "launcher.exe",
        "upload.exe",
        "connect.exe",
        "level.exe",
        "rmm.exe",
        "rdp.exe",
        "supporttool.exe",
        # admin and developer tools that are not remote-access software
        "perl.exe",
        "putty.exe",
        "kitty.exe",
        "plink.exe",
        "winscp.exe",
        "xshell.exe",
        "zoc.exe",
        "rdcman.exe",
        "psexec.exe",
        "paexec.exe",
        "csexec.exe",
        "remcom.exe",
        "xcmd.exe",
        "ninite.exe",
        "insync.exe",
        "nvda.exe",
        "qq.exe",
    }
)
# a hardware-monitoring driver many unrelated programs install
STOP_SERVICES = frozenset({"winring0_1_2_0"})
MIN_STEM = 4  # "rd.exe", "si.exe", "g2m.exe": too short to be specific
MIN_SERVICE = 6
_EXE = re.compile(r"([^\\\"/]+\.exe)", re.I)


def _exe(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    name = ntpath.basename(value.replace("/", "\\")).strip().strip('"').lower()
    if not name.endswith(".exe") or "*" in name or "<" in name or name in STOP:
        return None
    if len(name.removesuffix(".exe")) < MIN_STEM:
        return None
    return name


def _service(value: Any) -> str | None:
    """A service name, lower case. A name with a placeholder (``Name (<thumbprint>)``)
    keeps its fixed part with a trailing ``*``: a prefix match."""
    if not isinstance(value, str):
        return None
    parts = re.split(r"[<(*]", value, maxsplit=1)
    fixed = parts[0].strip().lower()
    if len(fixed) < MIN_SERVICE or fixed in STOP_SERVICES:
        return None
    return fixed + "*" if len(parts) > 1 else fixed


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    return [value] if value else []


def build(checkout: Path) -> dict[str, Any]:
    tools = []
    for path in sorted((checkout / "yaml").glob("*.yaml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or not isinstance(doc.get("Name"), str):
            continue
        files: set[str] = set()
        services: set[str] = set()
        details = doc.get("Details") or {}
        for pe in _as_list(details.get("PEMetadata")):
            if isinstance(pe, dict):
                for key in ("Filename", "OriginalFileName"):
                    if name := _exe(pe.get(key)):
                        files.add(name)
        for p in _as_list(details.get("InstallationPaths")):
            if name := _exe(p):
                files.add(name)
        for ev in _as_list((doc.get("Artifacts") or {}).get("EventLog")):
            if isinstance(ev, dict) and ev.get("EventID") in (7045, 4697):
                if service := _service(ev.get("ServiceName")):
                    services.add(service)
                found = _EXE.search(str(ev.get("ImagePath") or ""))
                if found and (name := _exe(found.group(1))):
                    files.add(name)
        if files or services:
            tools.append(
                {"name": doc["Name"][:80], "files": sorted(files), "services": sorted(services)}
            )
    commit = subprocess.run(  # noqa: S603 (fixed arguments)
        ["git", "-C", str(checkout), "log", "-1", "--format=%H %cs"],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    ).stdout.split()
    return {
        "source": "LOLRMM, https://github.com/magicsword-io/LOLRMM",
        "licence": "Apache-2.0",
        "commit": commit[0] if commit else None,
        "date": commit[1] if len(commit) > 1 else None,
        "note": "derived extract: tool names, executable and service names, filtered",
        "tools": tools,
    }


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__)
        return 2
    data = build(Path(argv[1]))
    Path(argv[2]).write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n")
    print(f"{len(data['tools'])} tools written to {argv[2]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
