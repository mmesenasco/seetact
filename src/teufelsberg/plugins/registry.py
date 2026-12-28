# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Plugin discovery through the ``teufelsberg.plugins`` entry-point group."""

from __future__ import annotations

from importlib.metadata import entry_points

from teufelsberg.plugins.api import ATTACK_TACTICS, CollectorPlugin

GROUP = "teufelsberg.plugins"
_extra: dict[str, type[CollectorPlugin]] = {}


def _check(name: str, plugin: type[CollectorPlugin]) -> None:
    from teufelsberg.feeds import CoreFeed, core_feeds

    if name in core_feeds():
        raise ValueError(f"plugin name {name!r} is reserved for a core feed")
    if issubclass(plugin, CoreFeed):
        raise ValueError(f"{name!r}: a core feed cannot be registered as a plugin")
    odd = sorted(plugin.reported_tactics - set(ATTACK_TACTICS))
    if odd:
        raise ValueError(f"{name!r}: not ATT&CK tactics: {', '.join(odd)}")
    attrs = plugin.normalized_attributes
    if plugin.reported_tactics and attrs is not None and "attack_tactic" not in attrs:
        raise ValueError(f"{name!r}: reports tactics but does not set attack_tactic")


def register(name: str, plugin: type[CollectorPlugin]) -> None:
    """Register a plugin class in-process (tests and embedded use)."""
    _check(name, plugin)
    _extra[name] = plugin


def available_plugins() -> dict[str, type[CollectorPlugin]]:
    found: dict[str, type[CollectorPlugin]] = {}
    for ep in entry_points(group=GROUP):
        cls = ep.load()
        if not (isinstance(cls, type) and issubclass(cls, CollectorPlugin)):
            raise TypeError(f"entry point {ep.name!r} is not a CollectorPlugin")
        _check(ep.name, cls)
        found[ep.name] = cls
    found.update(_extra)
    from teufelsberg.feeds import core_feeds

    found.update(core_feeds())
    return found


def load_plugin(name: str) -> type[CollectorPlugin]:
    plugins = available_plugins()
    if name not in plugins:
        raise LookupError(f"unknown plugin {name!r}; available: {', '.join(sorted(plugins))}")
    return plugins[name]
