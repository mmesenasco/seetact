"""ADR 0014: plugins reach the core only through teufelsberg.plugins.api."""

from __future__ import annotations

import ast
from pathlib import Path

import teufelsberg
from teufelsberg.plugins.registry import available_plugins

PKG = Path(teufelsberg.__file__).parent
FORBIDDEN_PREFIXES = (
    "teufelsberg.db",
    "teufelsberg.vault",
    "teufelsberg.evidence",
    "teufelsberg.ingest",
    "teufelsberg.runtime",
    "teufelsberg.auth",
    "teufelsberg.bootstrap",
    "teufelsberg.app",
    "teufelsberg.api",
    "teufelsberg.config",
)
ALLOWED_PREFIXES = (
    "teufelsberg.plugins.api",
    "teufelsberg.plugins.actuators",  # the plugin API of responders (ADR 0072)
    "teufelsberg.plugins.mapping",
    "teufelsberg.plugins.formats",
    "teufelsberg.plugins.eve",
    "teufelsberg.plugins.firewall",  # what every firewall says in the same words
    "teufelsberg.plugins.rmm",
    "teufelsberg.plugins.ssh",  # the routine lines of an SSH server, text only
    "teufelsberg.plugins.transfer",
    "teufelsberg.i18n",
)


def _imports(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.append(node.module)
    return names


def test_collectors_respect_the_plugin_boundary() -> None:
    offenders = []
    for path in (PKG / "collectors").rglob("*.py"):
        own = "teufelsberg.collectors." + path.relative_to(PKG / "collectors").parts[0]
        for name in _imports(path):
            if not name.startswith("teufelsberg"):
                continue
            if name.startswith(ALLOWED_PREFIXES) or name.startswith(own):
                continue
            if name.startswith(FORBIDDEN_PREFIXES) or name.startswith("teufelsberg.collectors"):
                offenders.append(f"{path.relative_to(PKG)} imports {name}")
            else:
                offenders.append(f"{path.relative_to(PKG)} imports non-API module {name}")
    assert offenders == []


def test_builtin_plugins_are_registered() -> None:
    assert "crowdsec" in available_plugins()
