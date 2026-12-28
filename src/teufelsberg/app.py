# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""FastAPI application factory."""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.types import Scope

from teufelsberg import (
    __version__,
    access_api,
    actions_api,
    ai_api,
    api,
    assessment_api,
    audit_api,
    campaigns_api,
    case_report_api,
    cases_api,
    csaf_keys_api,
    display_api,
    events_api,
    guides_api,
    health,
    inventory_api,
    local_model_api,
    me_api,
    metrics,
    notifications_api,
    rules_api,
    scoped_exceptions_api,
    settings_api,
    source_products,
    summary_api,
    triage_api,
    users_api,
)
from teufelsberg.actuators import ActuatorStore
from teufelsberg.ai.connections import AiStore
from teufelsberg.ai.investigation import Investigator
from teufelsberg.ai.reporting import Reporter
from teufelsberg.ai.response import Responder
from teufelsberg.ai.triage import Triager
from teufelsberg.ai.verify import Verifier
from teufelsberg.assets import AssetBook, OuiTable, sync_devices
from teufelsberg.auth import routes as auth_routes
from teufelsberg.auth import second_factor_routes, sso_routes
from teufelsberg.auth.scopes import Forbidden, NotAuthenticated
from teufelsberg.auth.sso import SsoStore
from teufelsberg.bans import ActiveBans
from teufelsberg.bootstrap import bootstrap_admin, make_vault, sync_sites
from teufelsberg.campaign_book import SWEEP_S as CAMPAIGNS_SWEEP_S
from teufelsberg.campaign_book import CampaignBook
from teufelsberg.case_coordinator import SWEEP_S, Coordinator
from teufelsberg.config import ConfigError, Settings
from teufelsberg.db.engine import make_engine, make_sessionmaker
from teufelsberg.db.migrate import is_at_head, upgrade_to_head
from teufelsberg.embed.service import LocalModel
from teufelsberg.engine.config import load_engine_config
from teufelsberg.engine.correlation.budget import check_budget
from teufelsberg.engine.correlation.rules import load_rules
from teufelsberg.engine.correlation.testing import run_rule_tests
from teufelsberg.engine.service import EngineService
from teufelsberg.evidence.chain import GLOBAL_CHAIN
from teufelsberg.evidence.writer import EvidenceWriter
from teufelsberg.executions import Executor
from teufelsberg.geoip import GeoIP
from teufelsberg.geoip import run_loop as geoip_loop
from teufelsberg.guides import load_guides
from teufelsberg.guides_api import notification_guide
from teufelsberg.ingest import routes as ingest_routes
from teufelsberg.ingest.freshness import FreshnessMonitor
from teufelsberg.ingest.onboarding import RejectionRecorder
from teufelsberg.ingest.pipeline import IngestPipeline
from teufelsberg.ingest.raw import RawStore
from teufelsberg.ingest.registry import SourceRegistry
from teufelsberg.ingest.rollup import RollupJob
from teufelsberg.ingest.routes import RejectionThrottle
from teufelsberg.ingest.sources import SourceRuntime
from teufelsberg.ingest.syslog.listener import SyslogListener
from teufelsberg.instance_lock import InstanceLock
from teufelsberg.inventory import sync_inventory
from teufelsberg.level_shadow import FIRST_S as SHADOW_FIRST_S
from teufelsberg.level_shadow import SWEEP_S as SHADOW_SWEEP_S
from teufelsberg.level_shadow import LevelShadowBook
from teufelsberg.logging import configure_logging, get_logger
from teufelsberg.modules import Module, import_models, load_modules
from teufelsberg.network_context import ScannerLookup
from teufelsberg.notify.channels import load_channels
from teufelsberg.notify.digest import DigestScheduler
from teufelsberg.notify.outbox import Notifier, Outbox
from teufelsberg.notify.store import ChannelStore
from teufelsberg.plugins.host import PluginHost
from teufelsberg.proxy_ranges import ProxyRanges
from teufelsberg.proxy_ranges import run_loop as proxies_loop
from teufelsberg.retention import Cutoffs, RetentionJob
from teufelsberg.runtime import Runtime
from teufelsberg.scenarios import ScenarioCatalogue
from teufelsberg.scenarios import run_loop as scenarios_loop
from teufelsberg.self_signals import SelfSignals
from teufelsberg.sentinel_link import SHARE_REASONS, SentinelLink, ask_share
from teufelsberg.settings_api import apply_public_addresses
from teufelsberg.settings_store import SettingsStore
from teufelsberg.shares import ShareError
from teufelsberg.system_log import SystemLog
from teufelsberg.tls import note_change as note_tls_change
from teufelsberg.tls import prepare as prepare_tls
from teufelsberg.vault import (
    VaultKeyMismatch,
    VaultKeyMissing,
    check_key,
    seal_clear_values,
)
from teufelsberg.web import access as web_access
from teufelsberg.web import ai as web_ai
from teufelsberg.web import audit as web_audit
from teufelsberg.web import campaigns as web_campaigns
from teufelsberg.web import case_report as web_case_report
from teufelsberg.web import cases as web_cases
from teufelsberg.web import display as web_display
from teufelsberg.web import episodes as web_episodes
from teufelsberg.web import exceptions as web_exceptions
from teufelsberg.web import inventory as web_inventory
from teufelsberg.web import localtime
from teufelsberg.web import new_count as web_new_count
from teufelsberg.web import notifications as web_notifications
from teufelsberg.web import profile as web_profile
from teufelsberg.web import reports as web_reports
from teufelsberg.web import response as web_response
from teufelsberg.web import routes as web_routes
from teufelsberg.web import rules as web_rules
from teufelsberg.web import settings as web_settings
from teufelsberg.web import sources as web_sources
from teufelsberg.web import users as web_users
from teufelsberg.web.templating import STATIC_DIR, add_template_dir, asset_hash

log = get_logger(__name__)

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
    "form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}
ALWAYS_AVAILABLE = ("/healthz", "/readyz")
HSTS = "max-age=31536000"


async def _start(runtime: Runtime) -> None:
    settings = runtime.settings
    # from the first warning on; written once the database is ready (ADR 0067)
    runtime.system_log = SystemLog(runtime.sessionmaker, lambda: runtime.site_ids)
    runtime.system_log.install()
    if settings.legacy_env:
        log.warning(
            "legacy_environment_variables",
            names=list(settings.legacy_env),
            advice="rename TEUFELSBERG_ to SEETACT_ before 1.0 (ADR 0042); "
            "`seetact config env` lists the new names",
        )
    if not await runtime.lock.acquire():
        runtime.not_ready_reason = "another instance holds the instance lock"
        log.error("instance_lock_unavailable", data_dir=str(settings.data_dir))
        return
    if settings.database.auto_migrate:
        await upgrade_to_head(runtime.engine)
    elif not await is_at_head(runtime.engine):
        runtime.not_ready_reason = "database schema is not at the expected migration"
        log.error("migrations_pending")
        return
    if runtime.vault.locked:
        if settings.sentinel.url is None:
            runtime.not_ready_reason = (
                "the vault key is split and its second share has not arrived: mount the "
                "recovery share as SEETACT_SECRETS__VAULT_RECOVERY_SHARE_FILE for this start"
            )
            log.error("vault_share_missing")
            return
        # the rest of the start waits for the sentinel's share, without holding up the
        # server: /readyz says what it waits for (ADR 0069)
        runtime.background.append(asyncio.create_task(_unlock_loop(runtime), name="unlock"))
        return
    await _start_open(runtime)


SHARE_RETRY_S = 15.0


async def _unlock_loop(runtime: Runtime) -> None:
    """Ask the sentinel for its share of the vault key until it gives it, then go on."""
    first = True
    while first or not await _pause(runtime, SHARE_RETRY_S):
        first = False
        share, why = await ask_share(runtime.settings.sentinel, runtime.boot)
        if share is None:
            runtime.not_ready_reason = (
                "the vault key is split: waiting for the sentinel's second share ("
                + SHARE_REASONS.get(why, why)
                + "); a recovery share as SEETACT_SECRETS__VAULT_RECOVERY_SHARE_FILE "
                "also opens it"
            )
            log.warning("vault_share_waiting", reason=why)
            continue
        try:
            runtime.vault.unlock(share)
        except ShareError as exc:
            runtime.not_ready_reason = f"the sentinel's share does not open the vault: {exc}"
            log.error("vault_share_mismatch", error=str(exc))
            return
        log.info("vault_share_received")
        if runtime.stopping.is_set():
            return
        await _start_open(runtime)
        if runtime.ready:
            await runtime.writer.append_audit(
                chain_id=GLOBAL_CHAIN,
                site_id=None,
                actor_type="system",
                actor_id="sentinel",
                action="vault.share_received",
                subject="vault",
                details={"boot": runtime.boot[:8]},
            )
        return


async def _start_open(runtime: Runtime) -> None:
    """The start, once the vault key is whole."""
    settings = runtime.settings
    try:
        await check_key(runtime.sessionmaker, runtime.vault)
    except VaultKeyMissing as exc:
        runtime.not_ready_reason = (
            "no vault key configured, but this database already has one: "
            "check SEETACT_SECRETS__VAULT_KEY_FILE"
        )
        log.error("vault_key_missing", error=str(exc))
        return
    except VaultKeyMismatch as exc:
        runtime.not_ready_reason = "the vault key does not match the database"
        log.error("vault_key_mismatch", error=str(exc))
        return
    if runtime.vault.recovered:  # a person mounted the recovery share (ADR 0069)
        await runtime.writer.append_audit(
            chain_id=GLOBAL_CHAIN,
            site_id=None,
            actor_type="system",
            actor_id="config",
            action="vault.recovery_share_used",
            subject="vault",
            details={},
        )
        log.warning("vault_opened_with_recovery_share")
    sealed = await seal_clear_values(runtime.sessionmaker, runtime.vault)
    if sealed:  # values written before ADR 0068, sealed once
        log.info("vault_values_sealed", values=sealed)
    runtime.site_ids = await sync_sites(runtime.sessionmaker, settings)
    await sync_inventory(runtime.sessionmaker, runtime.writer, settings, runtime.site_ids)
    try:  # made by `serve` before the server starts; checked again here (ADR 0046)
        runtime.tls = prepare_tls(settings)
    except ConfigError as exc:
        log.error("startup_failed", reason="configuration", error=str(exc))
        raise
    if runtime.tls is not None:
        # the fingerprint lets a person check the certificate a browser warns about
        log.info(
            "tls_certificate",
            mode=runtime.tls.mode,
            fingerprint_sha256=runtime.tls.fingerprint,
            not_after=runtime.tls.not_after.isoformat(),
            names=list(runtime.tls.names),
        )
        if (settings.server.public_url or "").startswith("http://"):
            # the setup steps for tools use public_url: they would send to plain HTTP
            log.warning("public_url_not_https", hint="set server.public_url to https://")
        if runtime.tls.only_loopback:
            log.warning(
                "tls_loopback_only",
                hint="set server.public_url or server.tls.hostnames: push sources on the "
                "network cannot verify a certificate for localhost only",
            )
    started = datetime.now(UTC)
    try:  # push sources must follow a new certificate or protocol: never silent
        runtime.tls_change = note_tls_change(
            settings, runtime.tls.fingerprint if runtime.tls else None, started
        )
    except OSError as exc:
        log.warning("tls_record_unwritable", error=str(exc))
    if runtime.tls_change is not None and runtime.tls_change.at == started:
        log.warning(
            "tls_changed",
            at=runtime.tls_change.at.isoformat(),
            previous=runtime.tls_change.previous,
            current=runtime.tls_change.current,
        )
    # before the sources: a site's runtime domains shape them (ADR 0031)
    runtime.settings_store = SettingsStore(runtime.sessionmaker, settings)
    await runtime.settings_store.load()
    # devices the configuration file declares (ADR 0053); a conflict leaves one out
    runtime.device_conflicts = await sync_devices(
        runtime.sessionmaker,
        runtime.writer,
        settings,
        runtime.site_ids,
        Cutoffs.at(runtime.settings_store.retention(), datetime.now(UTC)).events,
    )
    runtime.guides = load_guides(settings.guides.directory)
    for problem in runtime.guides.problems:  # our own validator's words, no file content
        log.warning("guide_file_skipped", problem=problem)
    runtime.registry = SourceRegistry(
        runtime.sessionmaker, runtime.writer, settings, runtime.site_ids
    )
    runtime.registry.domains_for = runtime.settings_store.domains
    try:
        runtime.sources = await runtime.registry.load()
        runtime.channels = load_channels(settings)
    except ConfigError as exc:
        log.error("startup_failed", reason="configuration", error=str(exc))
        raise
    # Runtime channels join the same dictionary, which every reader shares (ADR 0045).
    runtime.channel_store = ChannelStore(
        runtime.sessionmaker, runtime.vault, settings, runtime.channels
    )
    await runtime.channel_store.load()
    runtime.ai_store = AiStore(runtime.sessionmaker, runtime.vault, settings)
    await runtime.ai_store.load()
    runtime.sso = SsoStore(runtime.sessionmaker, settings, runtime.writer)
    await runtime.sso.load()
    runtime.triager = Triager(runtime)
    runtime.investigator = Investigator(runtime)
    await runtime.investigator.recover(datetime.now(UTC))
    runtime.responder = Responder(runtime)
    runtime.verifier = Verifier(runtime)
    runtime.reporter = Reporter(runtime)
    runtime.campaigns = CampaignBook(runtime)
    runtime.level_shadow = LevelShadowBook(runtime)
    runtime.coordinator = Coordinator(runtime)
    await runtime.coordinator.recover()
    runtime.actuators = ActuatorStore(
        runtime.sessionmaker, runtime.vault, settings, runtime.site_ids
    )
    await runtime.actuators.load()
    runtime.executor = Executor(runtime)
    await runtime.executor.recover()
    vault = runtime.vault
    runtime.assets = AssetBook(runtime.sessionmaker)
    if settings.inventory.oui_file is not None:
        try:
            runtime.oui = OuiTable.load(settings.inventory.oui_file)
        except ConfigError as exc:
            log.error("startup_failed", reason="configuration", error=str(exc))
            raise
    runtime.ingest = IngestPipeline(
        runtime.sessionmaker,
        runtime.sources,
        RawStore(settings.data_dir / "raw"),
        lambda site_id, name, value: vault.keyed_hash(site_id, "personal." + name, value)[:24],
        lambda session, site_id, value: vault.tokenize(session, site_id, "account", value),
        assets=runtime.assets,
    )
    for site_cfg in settings.sites:
        apply_public_addresses(runtime, site_cfg.name)  # ADR 0057
    runtime.freshness = FreshnessMonitor(
        runtime.sessionmaker, runtime.writer, runtime.sources, runtime.started_at
    )
    runtime.plugin_host = PluginHost(runtime.sources, runtime.ingest, runtime.freshness)
    runtime.bans = ActiveBans(runtime)
    runtime.syslog = SyslogListener(
        settings.syslog, lambda: runtime.sources, runtime.ingest, runtime.freshness
    )

    def on_change(name: str, src: SourceRuntime | None) -> None:
        runtime.plugin_host.apply(name, src)
        # A syslog source added or removed at runtime starts or stops the listener.
        runtime.background.append(asyncio.create_task(runtime.syslog.sync(), name="syslog-sync"))

    runtime.registry.on_change = on_change
    runtime.notifier = Notifier(runtime.sessionmaker, runtime.channels)
    runtime.ingest_throttle = RejectionThrottle()
    runtime.rejections = RejectionRecorder(runtime.sessionmaker)
    runtime.rollup = RollupJob(
        runtime.sessionmaker,
        runtime.writer,
        runtime.site_ids,
        runtime.settings_store.retention().events_days,
    )
    await bootstrap_admin(runtime.writer, settings)
    await runtime.writer.append_audit(
        chain_id=GLOBAL_CHAIN,
        site_id=None,
        actor_type="system",
        actor_id="system",
        action="system.started",
        subject="instance",
        details={"version": __version__},
    )
    if settings.engine.enabled:
        try:
            engine_config = load_engine_config(settings.engine.rules_file)
            rules = load_rules(settings.engine.correlation_rules)
            if settings.engine.correlation_rules is not None:  # the shipped ones run in CI
                failures = [f for r in rules for f in run_rule_tests(r, rules)]
                if failures:
                    raise ConfigError(f"engine.correlation_rules: {failures[0]}")
            check_budget(rules, settings.engine.correlation_memory_budget_mib)
        except ConfigError as exc:
            log.error("startup_failed", reason="engine_configuration", error=str(exc))
            raise
        for guide_id in runtime.guides.dangling({r.id for r in rules}):
            log.warning("guide_rule_unknown", guide=guide_id)
        runtime.engine_service = EngineService(
            runtime.sessionmaker,
            runtime.vault,
            settings,
            runtime.site_ids,
            engine_config,
            rules,
            outbox=Outbox(
                runtime.channels,
                settings.server.public_url,
                guide_for=lambda site, level, missing: notification_guide(
                    runtime, site, level=level, missing=missing
                ),
                zone_for=lambda site: runtime.settings_store.profile(site).timezone or "",
                acting_for=lambda site: runtime.actuators.acting(site),
            ),
        )
        # a rise to 4 or 5 opens or wakes cases, which dispatch the triage (ADR 0071)
        runtime.engine_service.on_rise = runtime.coordinator.on_rise
        await runtime.engine_service.start()
    # Events about seetact itself (ADR 0065): after the bootstrap admin, so that history
    # is not replayed at the very first start.
    runtime.self_signals = SelfSignals(
        runtime.sessionmaker,
        runtime.vault,
        runtime.site_ids,
        pseudonymize=runtime.ingest.pseudonymize,
        tokenize=runtime.ingest.tokenize,
        outbox=runtime.engine_service.outbox
        if runtime.engine_service is not None
        else Outbox(
            runtime.channels,
            settings.server.public_url,
            zone_for=lambda site: runtime.settings_store.profile(site).timezone or "",
            acting_for=lambda site: runtime.actuators.acting(site),
        ),
    )
    await runtime.self_signals.start()
    if settings.sentinel.url is not None:  # the heartbeat to the sentinel (ADR 0065)
        runtime.sentinel_link = SentinelLink(
            settings.sentinel,
            runtime.sessionmaker,
            runtime.vault,
            runtime.site_ids,
            runtime.started_at,
            certificate=runtime.tls.fingerprint if runtime.tls is not None else None,
            boot=runtime.boot,
        )
    runtime.plugin_host.start()
    try:
        await runtime.syslog.sync()
    except OSError as exc:  # a port in use: the rest still runs, and it shows
        runtime.not_ready_reason = "the syslog listener cannot open its ports"
        log.error("syslog_listen_failed", error=str(exc))
    runtime.background.append(asyncio.create_task(_freshness_loop(runtime), name="freshness"))
    runtime.background.append(asyncio.create_task(_rollup_loop(runtime), name="rollup"))
    runtime.retention = RetentionJob(
        runtime.sessionmaker,
        runtime.writer,
        runtime.ingest.raw,
        runtime.settings_store,
        runtime.site_ids,
        assets=runtime.assets,
    )
    runtime.background.append(asyncio.create_task(_retention_loop(runtime), name="retention"))
    runtime.background.append(asyncio.create_task(_refresh_loop(runtime), name="sources"))
    if runtime.engine_service is not None:
        runtime.background.append(asyncio.create_task(_engine_loop(runtime), name="engine"))
    runtime.background.append(asyncio.create_task(_notify_loop(runtime), name="notify"))
    runtime.background.append(asyncio.create_task(_self_signals_loop(runtime), name="self"))
    runtime.background.append(asyncio.create_task(_system_log_loop(runtime), name="system-log"))
    if runtime.sentinel_link is not None:
        runtime.background.append(
            asyncio.create_task(_sentinel_loop(runtime, runtime.sentinel_link), name="sentinel")
        )
    runtime.background.append(asyncio.create_task(_triage_loop(runtime), name="ai-triage"))
    runtime.background.append(
        asyncio.create_task(_investigation_loop(runtime), name="ai-investigation")
    )
    runtime.background.append(asyncio.create_task(_case_loop(runtime), name="case-coordinator"))
    runtime.background.append(asyncio.create_task(_campaign_loop(runtime), name="campaigns"))
    if runtime.engine_service is not None:
        runtime.background.append(asyncio.create_task(_shadow_loop(runtime), name="level-shadow"))
    runtime.background.append(asyncio.create_task(_action_loop(runtime), name="actions"))
    runtime.background.append(
        asyncio.create_task(_source_products_loop(runtime), name="source-products")
    )
    runtime.digest = DigestScheduler(runtime)
    runtime.background.append(asyncio.create_task(_digest_loop(runtime), name="digest"))
    for module in runtime.modules:
        runtime.background.append(
            asyncio.create_task(_module_loop(runtime, module), name=f"module-{module.name}")
        )
    if runtime.settings.geoip.enabled:
        runtime.geoip = GeoIP(runtime.settings.geoip, runtime.settings.data_dir)
        runtime.geoip.load()
        if runtime.settings.geoip.file is None:
            runtime.background.append(
                asyncio.create_task(
                    geoip_loop(runtime.geoip, lambda s: _pause(runtime, s)), name="geoip"
                )
            )
    runtime.scanners = ScannerLookup(runtime.settings.network_context.reverse_dns)
    if runtime.settings.network_context.proxy_ranges:
        # CDN and proxy ranges (ADR 0070): read at run time, the last good copy kept
        proxies = ProxyRanges(runtime.settings.data_dir)
        proxies.load()
        runtime.proxies = proxies
        runtime.ingest.indicators.proxy = lambda ip: proxies.operator_of(ip) is not None
        runtime.background.append(
            asyncio.create_task(
                proxies_loop(proxies, lambda s: _pause(runtime, s)), name="proxy-ranges"
            )
        )
    if runtime.settings.geoip.enabled and runtime.settings.geoip.organisation:
        # the organisation of an address (ADR 0070): its own file, the same rules
        orgs = GeoIP(runtime.settings.geoip, runtime.settings.data_dir, kind="organisation")
        orgs.load()
        runtime.organisations = orgs
        if runtime.settings.geoip.asn_file is None:
            runtime.background.append(
                asyncio.create_task(
                    geoip_loop(orgs, lambda s: _pause(runtime, s), first_delay_s=90.0),
                    name="geoip-asn",
                )
            )
    # the local helper model (ADR 0064): off unless a person turned it on
    runtime.local_model = LocalModel(runtime.settings.data_dir, runtime.settings_store)
    runtime.local_model.start()
    runtime.scenarios = ScenarioCatalogue(runtime.settings.data_dir)
    runtime.scenarios.load()
    runtime.background.append(
        asyncio.create_task(
            scenarios_loop(
                runtime.scenarios,
                lambda: any(
                    getattr(src.plugin, "name", "") == "crowdsec"
                    for src in runtime.sources.values()
                ),
                lambda s: _pause(runtime, s),
            ),
            name="scenarios",
        )
    )
    runtime.ready = True
    runtime.not_ready_reason = ""
    log.info(
        "started",
        version=__version__,
        sites=sorted(runtime.site_ids),
        sources=sorted(runtime.sources),
    )


async def _pause(runtime: Runtime, seconds: float) -> bool:
    """Wait between iterations; return True at once when the app is stopping."""
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(runtime.stopping.wait(), seconds)
    return runtime.stopping.is_set()


TRIAGE_POLL_S = 2.0


async def _triage_loop(runtime: Runtime) -> None:
    """AI triages queued after a rise of the level or on request (ADR 0047): one at a
    time, never inside the engine; a stop waits for the triage in progress."""
    while not await _pause(runtime, TRIAGE_POLL_S):
        try:
            await runtime.triager.drain()
            if runtime.responder is not None:  # proposals for a case (ADR 0072)
                await runtime.responder.drain()
            if runtime.verifier is not None:  # summaries of verifications (ADR 0071)
                await runtime.verifier.drain()
            if runtime.reporter is not None:  # drafts of case reports (ADR 0071)
                await runtime.reporter.drain()
        except Exception:
            log.exception("ai_triage_loop_failed")


async def _case_loop(runtime: Runtime) -> None:
    """Wake the cases that are not closed once a minute (ADR 0071): new events in their
    episodes, or a limit that has passed."""
    while not await _pause(runtime, SWEEP_S):
        coordinator = runtime.coordinator
        if coordinator is None:
            continue
        try:
            await coordinator.sweep()
        except Exception:
            log.exception("case_sweep_failed")


async def _campaign_loop(runtime: Runtime) -> None:
    """Tie the episodes that arrived to their campaigns once a minute (ADR 0077)."""
    while not await _pause(runtime, CAMPAIGNS_SWEEP_S):
        try:
            await runtime.campaigns.sweep()
        except Exception:
            log.exception("campaign_sweep_failed")


async def _shadow_loop(runtime: Runtime) -> None:
    """Follow the input log with the new level count, which decides nothing (ADR 0076)."""
    wait: float = SHADOW_FIRST_S
    while not await _pause(runtime, wait):
        wait = SHADOW_SWEEP_S
        try:
            await runtime.level_shadow.sweep()
        except Exception:
            log.exception("level_shadow_sweep_failed")


async def _action_loop(runtime: Runtime) -> None:
    """Approved actions run, held ones are released, due ones undone (ADR 0072). An
    approval wakes it at once; otherwise a pass every ``ACTION_LOOP_S``."""
    last = 0.0
    while not await _pause(runtime, 1.0):
        executor = runtime.executor
        if executor is None:
            continue
        now = time.monotonic()
        if not executor.wake.is_set() and now - last < ACTION_LOOP_S:
            continue
        executor.wake.clear()
        last = now
        try:
            await executor.step()
        except Exception:
            log.exception("action_loop_failed")


ACTION_LOOP_S = 15.0


async def _investigation_loop(runtime: Runtime) -> None:
    """AI investigations requested by a person (ADR 0060): one at a time, apart from the
    triages so a long investigation never delays one."""
    while not await _pause(runtime, TRIAGE_POLL_S):
        try:
            await runtime.investigator.drain()
        except Exception:
            log.exception("ai_investigation_loop_failed")


SOURCE_PRODUCTS_S = 60.0


async def _source_products_loop(runtime: Runtime) -> None:
    """Products sources report about themselves (ADR 0061): in step with the active
    sources at start, then after any change of a source, within a minute."""
    first = True
    while first or not await _pause(runtime, SOURCE_PRODUCTS_S):
        first = False
        try:
            await source_products.sync(runtime)
        except Exception:
            log.exception("source_products_failed")


FRESHNESS_INTERVAL_S = 30.0


SELF_SIGNALS_S = 5.0


async def _self_signals_loop(runtime: Runtime) -> None:
    """Audit entries about seetact itself become events, notified at once (ADR 0065)."""
    while not await _pause(runtime, SELF_SIGNALS_S):
        try:
            created = await runtime.self_signals.run_once(datetime.now(UTC))
        except Exception:
            log.exception("self_signals_failed")
            continue
        if created and runtime.sentinel_link is not None:
            runtime.sentinel_link.wake.set()  # the sentinel hears of it at once


SYSTEM_LOG_S = 5.0


async def _system_log_loop(runtime: Runtime) -> None:
    """seetact's own warnings and errors, written in batches (ADR 0067)."""
    while not await _pause(runtime, SYSTEM_LOG_S):
        if runtime.system_log is not None:
            await runtime.system_log.flush()


async def _sentinel_loop(runtime: Runtime, link: SentinelLink) -> None:
    """The signed heartbeat (ADR 0065): every interval, or at once after a self event."""
    while not runtime.stopping.is_set():
        try:
            await link.send(datetime.now(UTC))
        except Exception:
            log.exception("sentinel_heartbeat_error")
        link.wake.clear()
        waiter = asyncio.ensure_future(link.wake.wait())
        stopper = asyncio.ensure_future(runtime.stopping.wait())
        _done, pending = await asyncio.wait(
            {waiter, stopper}, timeout=link.interval_s, return_when=asyncio.FIRST_COMPLETED
        )
        for task in pending:
            task.cancel()


async def _freshness_loop(runtime: Runtime) -> None:
    while not await _pause(runtime, FRESHNESS_INTERVAL_S):
        try:
            await runtime.freshness.check(datetime.now(UTC))
        except Exception:
            log.exception("freshness_check_failed")


async def _engine_loop(runtime: Runtime) -> None:
    service = runtime.engine_service
    assert service is not None
    while True:
        try:
            await service.step(datetime.now(UTC))
        except Exception:
            log.exception("engine_step_failed")
        if await _pause(runtime, runtime.settings.engine.tick_s):
            return


NOTIFY_INTERVAL_S = 5.0


async def _notify_loop(runtime: Runtime) -> None:
    while True:
        try:
            await runtime.notifier.run_once(datetime.now(UTC))
        except Exception:
            log.exception("notification_delivery_failed")
        if await _pause(runtime, NOTIFY_INTERVAL_S):
            return


async def _module_loop(runtime: Runtime, module: Module) -> None:
    """A module's periodic work (ADR 0073); a failure is logged and retried later."""
    while True:
        try:
            await module.run(runtime, lambda s: _pause(runtime, s))
            return
        except Exception:
            log.exception("module_loop_failed", module=module.name)
        if await _pause(runtime, 60.0):
            return


DIGEST_CHECK_S = 300.0


async def _digest_loop(runtime: Runtime) -> None:
    """Enqueue the weekly digests when their slot comes (ADR 0044)."""
    while True:
        try:
            await runtime.digest.run_once(datetime.now(UTC))
        except Exception:
            log.exception("digest_failed")
        if await _pause(runtime, DIGEST_CHECK_S):
            return


SOURCES_REFRESH_S = 15.0


async def _refresh_loop(runtime: Runtime) -> None:
    """Pick up runtime-source changes made by another process (the CLI)."""
    while not await _pause(runtime, SOURCES_REFRESH_S):
        try:
            await runtime.registry.refresh()
        except Exception:
            log.exception("sources_refresh_failed")


ROLLUP_INTERVAL_S = 60.0


async def _rollup_loop(runtime: Runtime) -> None:
    while not await _pause(runtime, ROLLUP_INTERVAL_S):
        try:
            await runtime.rollup.run_once(datetime.now(UTC))
        except Exception:
            log.exception("ingest_rollup_failed")


RETENTION_CHECK_S = 3600.0


async def _retention_loop(runtime: Runtime) -> None:
    """Once a day (ADR 0012): the first check runs an hour after start, so a restart
    loop never purges repeatedly and a fresh install has time to settle."""
    while not await _pause(runtime, RETENTION_CHECK_S):
        try:
            now = datetime.now(UTC)
            if await runtime.retention.due(now):
                await runtime.retention.run_once(now)
                runtime.campaigns.forget()
        except Exception:
            log.exception("retention_failed")


# How long stopping waits for loops to finish the iteration in progress. Cancelling a
# task while it waits on the database can leave a write lock that the next writer
# waits out (30 s on SQLite), so loops stop between iterations instead.
STOP_GRACE_S = 5.0


async def _stop(runtime: Runtime) -> None:
    runtime.stopping.set()
    plugin_host = getattr(runtime, "plugin_host", None)

    async def core_loops() -> None:
        if runtime.background:
            _, pending = await asyncio.wait(runtime.background, timeout=STOP_GRACE_S)
            for task in pending:
                task.cancel()
        await asyncio.gather(*runtime.background, return_exceptions=True)
        runtime.background.clear()

    async def plugins() -> None:
        if plugin_host is not None:
            await plugin_host.stop(STOP_GRACE_S)

    # both within the same grace period, not one after the other
    await asyncio.gather(core_loops(), plugins())
    if runtime.system_log is not None:
        if runtime.ready:  # what the last seconds reported; the tables exist only when ready
            await runtime.system_log.flush()
        runtime.system_log.remove()
    listener = getattr(runtime, "syslog", None)
    if listener is not None:
        await listener.stop()
    if runtime.local_model is not None:
        runtime.local_model.close()


class StaticAssets(StaticFiles):
    """Static files with explicit caching. A URL carrying the file's current hash
    (``templating.static_url``) is immutable for a year; anything else, including an old
    page's link, is revalidated on every use, so a browser never keeps a stale copy."""

    async def get_response(self, path: str, scope: Scope) -> Response:
        response = await super().get_response(path, scope)
        query = parse_qs(scope.get("query_string", b"").decode("latin-1"))
        current = asset_hash(path)
        if response.status_code == 200 and current and query.get("v") == [current]:
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        else:
            response.headers["Cache-Control"] = "no-cache"
        return response


def create_app(settings: Settings) -> FastAPI:
    configure_logging(settings.logging.level)
    modules = load_modules()  # first-party modules (ADR 0073): found, never imported
    import_models(modules)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        engine = make_engine(settings)
        sessionmaker = make_sessionmaker(engine)
        vault = make_vault(settings)
        runtime = Runtime(
            settings=settings,
            engine=engine,
            sessionmaker=sessionmaker,
            vault=vault,
            writer=EvidenceWriter(sessionmaker, vault),
            lock=InstanceLock(engine, settings.data_dir),
        )
        runtime.modules = modules
        app.state.runtime = runtime
        try:
            await _start(runtime)
            yield
        finally:
            await _stop(runtime)
            await runtime.lock.release()
            await engine.dispose()

    hsts = settings.server.tls.mode == "files" and settings.server.tls.hsts
    app = FastAPI(
        title="seetact",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.middleware("http")
    async def guard(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        runtime: Runtime | None = getattr(request.app.state, "runtime", None)
        if (runtime is None or not runtime.ready) and request.url.path not in ALWAYS_AVAILABLE:
            response: Response = JSONResponse(
                {
                    "status": "not_ready",
                    "reason": runtime.not_ready_reason if runtime else "starting",
                },
                status_code=503,
            )
        else:
            # times on pages are in the time zone of the site the request is
            # about; stored data, the API and exports stay UTC
            zone = (
                localtime.site_zone(runtime, request.query_params.get("site"))
                if runtime is not None and runtime.ready
                else UTC
            )
            token = localtime.use(zone)
            try:
                response = await call_next(request)
            finally:
                localtime.reset(token)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if hsts:  # your own certificate only (ADR 0046)
            response.headers.setdefault("Strict-Transport-Security", HSTS)
        return response

    @app.exception_handler(NotAuthenticated)
    async def _not_authenticated(request: Request, _exc: NotAuthenticated) -> Response:
        if request.url.path.startswith("/api/") or request.url.path == "/metrics":
            return JSONResponse(
                {"detail": "authentication required"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
        return RedirectResponse("/login", status_code=303)

    @app.exception_handler(Forbidden)
    async def _forbidden(_request: Request, exc: Forbidden) -> Response:
        return JSONResponse({"detail": exc.reason}, status_code=403)

    app.include_router(health.router)
    app.include_router(guides_api.router)
    app.include_router(auth_routes.router)
    app.include_router(second_factor_routes.router)
    app.include_router(sso_routes.router)
    app.include_router(web_routes.router)
    app.include_router(web_episodes.router)
    app.include_router(web_sources.router)
    app.include_router(web_settings.router)
    app.include_router(web_notifications.router)
    app.include_router(web_response.router)
    app.include_router(web_ai.router)
    app.include_router(web_exceptions.router)
    app.include_router(web_case_report.router)
    app.include_router(web_cases.router)
    app.include_router(web_campaigns.router)
    app.include_router(web_new_count.router)
    app.include_router(web_rules.router)
    app.include_router(web_inventory.router)
    app.include_router(web_display.router)
    app.include_router(web_reports.router)
    app.include_router(web_users.router)
    app.include_router(web_access.router)
    app.include_router(web_profile.router)
    app.include_router(web_audit.router)
    app.include_router(api.router)
    app.include_router(events_api.router)
    app.include_router(inventory_api.router)
    app.include_router(csaf_keys_api.router)
    app.include_router(scoped_exceptions_api.router)
    app.include_router(cases_api.router)
    app.include_router(campaigns_api.router)
    app.include_router(case_report_api.router)
    app.include_router(actions_api.router)
    app.include_router(rules_api.router)
    app.include_router(display_api.router)
    app.include_router(settings_api.router)
    app.include_router(summary_api.router)
    app.include_router(notifications_api.router)
    app.include_router(ai_api.router)
    app.include_router(triage_api.router)
    app.include_router(assessment_api.router)
    app.include_router(users_api.router)
    app.include_router(access_api.router)
    app.include_router(local_model_api.router)
    app.include_router(me_api.router)
    app.include_router(audit_api.router)
    app.include_router(metrics.router)
    app.include_router(ingest_routes.router)
    for module in modules:
        if module.template_dir is not None:
            add_template_dir(module.template_dir)
        for router in module.routers():
            app.include_router(router)
    app.mount("/static", StaticAssets(directory=STATIC_DIR), name="static")
    return app
