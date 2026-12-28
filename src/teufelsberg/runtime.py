# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Process-wide runtime objects, stored on ``app.state.runtime``."""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from starlette.requests import Request

from teufelsberg.config import Settings
from teufelsberg.evidence.writer import EvidenceWriter
from teufelsberg.vault import Vault
from teufelsberg.watching import Blocking

if TYPE_CHECKING:
    from teufelsberg.actuators import ActuatorStore
    from teufelsberg.ai.connections import AiStore
    from teufelsberg.ai.investigation import Investigator
    from teufelsberg.ai.reporting import Reporter
    from teufelsberg.ai.response import Responder
    from teufelsberg.ai.triage import Triager
    from teufelsberg.ai.verify import Verifier
    from teufelsberg.assets import AssetBook, OuiTable
    from teufelsberg.auth.sso import SsoStore
    from teufelsberg.bans import ActiveBans
    from teufelsberg.campaign_book import CampaignBook
    from teufelsberg.case_coordinator import Coordinator
    from teufelsberg.embed.service import LocalModel
    from teufelsberg.engine.service import EngineService
    from teufelsberg.executions import Executor
    from teufelsberg.geoip import GeoIP
    from teufelsberg.guides import GuideLibrary
    from teufelsberg.ingest.freshness import FreshnessMonitor
    from teufelsberg.ingest.onboarding import RejectionRecorder
    from teufelsberg.ingest.pipeline import IngestPipeline
    from teufelsberg.ingest.registry import SourceRegistry
    from teufelsberg.ingest.rollup import RollupJob
    from teufelsberg.ingest.routes import RejectionThrottle
    from teufelsberg.ingest.sources import SourceRuntime
    from teufelsberg.ingest.syslog.listener import SyslogListener
    from teufelsberg.instance_lock import InstanceLock
    from teufelsberg.level_shadow import LevelShadowBook
    from teufelsberg.modules import Module
    from teufelsberg.network_context import ScannerLookup
    from teufelsberg.notify.channels import Channel
    from teufelsberg.notify.digest import DigestScheduler
    from teufelsberg.notify.outbox import Notifier
    from teufelsberg.notify.store import ChannelStore
    from teufelsberg.plugins.host import PluginHost
    from teufelsberg.proxy_ranges import ProxyRanges
    from teufelsberg.retention import RetentionJob
    from teufelsberg.scenarios import ScenarioCatalogue
    from teufelsberg.self_signals import SelfSignals
    from teufelsberg.sentinel_link import SentinelLink
    from teufelsberg.settings_store import SettingsStore
    from teufelsberg.system_log import SystemLog
    from teufelsberg.tls import TlsChange, TlsInfo


@dataclass
class Runtime:
    settings: Settings
    engine: AsyncEngine
    sessionmaker: async_sessionmaker[AsyncSession]
    vault: Vault
    writer: EvidenceWriter
    lock: InstanceLock
    site_ids: dict[str, str] = field(default_factory=dict)  # site name -> id
    # devices of the configuration file left out at start, by site name (ADR 0053)
    device_conflicts: dict[str, list[str]] = field(default_factory=dict)
    ready: bool = False
    not_ready_reason: str = "starting"
    started_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    sources: dict[str, SourceRuntime] = field(default_factory=dict)
    # Set during startup (app._start), once the instance lock is held:
    ingest: IngestPipeline = field(init=False)
    freshness: FreshnessMonitor = field(init=False)
    plugin_host: PluginHost = field(init=False)
    bans: ActiveBans = field(init=False)  # CrowdSec's, asked when an event is opened
    ingest_throttle: RejectionThrottle = field(init=False)
    rejections: RejectionRecorder = field(init=False)
    rollup: RollupJob = field(init=False)
    registry: SourceRegistry = field(init=False)
    notifier: Notifier = field(init=False)
    digest: DigestScheduler = field(init=False)  # the weekly digest (ADR 0044)
    settings_store: SettingsStore = field(init=False)
    retention: RetentionJob = field(init=False)
    syslog: SyslogListener = field(init=False)
    channels: dict[str, Channel] = field(default_factory=dict)  # notification channels
    channel_store: ChannelStore = field(init=False)  # runtime channels (ADR 0045)
    ai_store: AiStore = field(init=False)  # AI connections and roles (ADR 0047)
    sso: SsoStore = field(init=False)  # the single sign-on provider (ADR 0063)
    triager: Triager = field(init=False)  # AI triage of episodes (ADR 0047)
    investigator: Investigator = field(init=False)  # AI investigation (ADR 0060)
    campaigns: CampaignBook = field(init=False)  # episodes of one story (ADR 0077)
    level_shadow: LevelShadowBook = field(init=False)  # the new count, beside (ADR 0076)
    coordinator: Coordinator | None = None  # what runs next on a case (ADR 0071)
    responder: Responder | None = None  # the AI role response (ADR 0072)
    actuators: ActuatorStore = field(init=False)  # who carries out actions (ADR 0072)
    executor: Executor | None = None  # approved actions, run and undone (ADR 0072)
    verifier: Verifier | None = None  # the AI role verify (ADR 0071, point 5)
    reporter: Reporter | None = None  # the AI role reporting (ADR 0071)
    modules: list[Module] = field(default_factory=list)  # first-party modules (ADR 0073)
    # one reconciliation of the products sources report at a time (ADR 0061)
    source_products_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    background: list[asyncio.Task[None]] = field(default_factory=list)
    stopping: asyncio.Event = field(default_factory=asyncio.Event)  # set when the app stops
    engine_service: EngineService | None = None  # None when engine.enabled is false
    self_signals: SelfSignals = field(init=False)  # events about seetact itself (ADR 0065)
    system_log: SystemLog | None = None
    boot: str = field(
        default_factory=lambda: uuid.uuid4().hex
    )  # this start (ADR 0065, 0069)  # seetact's own warnings and errors (ADR 0067)
    sentinel_link: SentinelLink | None = None  # the heartbeat to the sentinel (ADR 0065)
    assets: AssetBook = field(init=False)
    oui: OuiTable | None = None  # MAC vendors, from inventory.oui_file (ADR 0035)
    # Display pairing refusals by address key: (first refusal, refused since) (ADR 0041).
    display_refusals: dict[str, tuple[float, int]] = field(default_factory=dict)
    geoip: GeoIP | None = None  # None when geoip.enabled is false (ADR 0041)
    organisations: GeoIP | None = None  # ADR 0070: None when geoip.organisation is false
    scanners: ScannerLookup | None = None  # ADR 0070: research scanners by reverse DNS
    proxies: ProxyRanges | None = None  # ADR 0070: CDN and proxy address ranges
    scenarios: ScenarioCatalogue | None = None  # CrowdSec's scenario catalogue (ADR 0056)
    # Live display summaries by site name: (monotonic time, data), shared by all screens.
    display_cache: dict[str, tuple[float, dict[str, Any]]] = field(default_factory=dict)
    blocking: Blocking = field(default_factory=Blocking)  # who can stop, who only watches
    guides: GuideLibrary = field(init=False)  # response guides (ADR 0043)
    local_model: LocalModel | None = None  # the local helper model (ADR 0064)
    tls: TlsInfo | None = None  # the certificate served, when seetact does HTTPS (ADR 0046)
    tls_change: TlsChange | None = None  # the last change of certificate or protocol


def get_runtime(request: Request) -> Runtime:
    runtime: Runtime = request.app.state.runtime
    return runtime


def client_ip(request: Request) -> str:
    """Client address as seen by the server (uvicorn applies trusted proxy headers)."""
    return request.client.host if request.client else "unknown"
