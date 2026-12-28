# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Runtime view of configured sources (built at startup from settings and the DB)."""

from __future__ import annotations

import asyncio
import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg.config import ConfigError, IPNetwork, Settings, SourceSettings
from teufelsberg.evidence.writer import EvidenceWriter
from teufelsberg.ingest.limits import SlidingWindow
from teufelsberg.plugins.api import CollectorPlugin
from teufelsberg.plugins.registry import load_plugin


@dataclass
class SourceRuntime:
    name: str
    id: str
    site_id: str
    cfg: SourceSettings
    plugin: CollectorPlugin
    secret: str | None
    networks: list[IPNetwork]
    config_version: str
    expected_freshness_s: int
    store_raw: bool
    categories: frozenset[str]
    options: dict[str, Any]  # validated against plugin.options_model, defaults applied
    soft: SlidingWindow
    hard: SlidingWindow
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    domains: tuple[str, ...] = ()  # the site's own domains (ADR 0022, "Entities")
    # Outbound credentials from the encrypted store, by option (ADR 0020): what
    # ``ctx.secret`` returns for an option set to ``@stored``. Never logged or shown.
    credentials: dict[str, str] = field(default_factory=dict, repr=False)


def _config_version(
    cfg: SourceSettings,
    plugin: CollectorPlugin,
    networks: list[IPNetwork],
    domains: tuple[str, ...] = (),
) -> str:
    """Hash of what shapes normalization: plugin + version, source settings, site networks
    and, for sources whose targets come from requests, the site's domains."""
    doc: dict[str, Any] = {
        "plugin": plugin.name,
        "plugin_version": plugin.version,
        "source": cfg.model_dump(mode="json", exclude={"secret_file"}),
        "networks": [str(n) for n in networks],
    }
    if domains:
        doc["domains"] = list(domains)
    return hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest()


def validate_options(plugin: type[CollectorPlugin], options: Mapping[str, Any]) -> dict[str, Any]:
    """Options checked against the plugin's typed model; raises ValidationError."""
    return plugin.options_model.model_validate(dict(options)).model_dump(mode="json")


def _plugin_and_options(cfg: SourceSettings) -> tuple[type[CollectorPlugin], dict[str, Any]]:
    """One-line ConfigError naming the source and field, never the value."""
    try:
        plugin = load_plugin(cfg.plugin)
    except LookupError as exc:
        raise ConfigError(f"sources.{cfg.name}.plugin: unknown plugin {cfg.plugin}") from exc
    if plugin.mode == "syslog" and cfg.senders is None:
        raise ConfigError(
            f"sources.{cfg.name}.senders: a syslog source needs the devices allowed to "
            "send: their addresses (addresses), the fingerprints of their TLS client "
            "certificates (cert_sha256), or both"
        )
    if plugin.mode != "syslog" and cfg.senders is not None:
        raise ConfigError(f"sources.{cfg.name}.senders: only syslog sources take senders")
    try:
        return plugin, validate_options(plugin, cfg.options)
    except ValidationError as exc:
        parts = []
        for err in exc.errors(include_input=False, include_url=False):
            where = ".".join(str(p) for p in err["loc"])
            prefix = f"sources.{cfg.name}.options" + (f".{where}" if where else "")
            parts.append(f"{prefix}: {str(err['msg']).removeprefix('Value error, ')}")
        raise ConfigError("; ".join(parts)) from exc


def check_sources(settings: Settings) -> None:
    """Validate every source's plugin and options before startup (exit 2 on error)."""
    for cfg in settings.sources:
        _plugin_and_options(cfg)


def _read_secret(cfg: SourceSettings) -> str | None:
    if cfg.secret_file is None:
        return None
    secret = cfg.secret_file.read_text(encoding="utf-8").strip()
    if len(secret) < 16:
        raise ValueError(f"source {cfg.name!r}: ingest secret must be at least 16 characters")
    return secret


async def sync_sources(
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
    site_ids: dict[str, str],
    writer: EvidenceWriter,
) -> dict[str, SourceRuntime]:
    """Reconcile and load sources without a running server (CLI). See ``SourceRegistry``."""
    from teufelsberg.ingest.registry import SourceRegistry

    return await SourceRegistry(sessionmaker, writer, settings, site_ids).load()
