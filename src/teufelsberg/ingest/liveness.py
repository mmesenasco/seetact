# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""How seetact knows a source is alive (ADR 0050), and the heartbeat setup step."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Literal

from teufelsberg.i18n import N_
from teufelsberg.ingest.sources import SourceRuntime
from teufelsberg.plugins.api import SetupStep

Liveness = Literal["heartbeat", "heartbeat_unset", "polling", "signal", "messages", "events"]
# Heartbeats this recent show that someone set one up, even without an interval.
RECENT_HEARTBEAT = timedelta(days=1)

LABELS: dict[str, str] = {
    "heartbeat": N_("Heartbeat"),
    "heartbeat_unset": N_("Heartbeats arrive, no interval set"),
    "polling": N_("seetact fetches it"),
    "signal": N_("seetact checks the tool"),
    "messages": N_("Every message from the device"),
    "events": N_("Events only: liveness unknown"),
}
DEFAULT_INTERVAL_S = 300


def liveness(
    src: SourceRuntime, last_heartbeat: datetime | None = None, now: datetime | None = None
) -> Liveness:
    """From the strongest sign of life to the weakest. Heartbeats arriving without an
    interval are not "unknown": someone set them up, but a missing one is not noticed
    until the interval is set."""
    if src.cfg.heartbeat_interval_s:
        return "heartbeat"
    if src.plugin.mode == "pull":
        return "polling"
    if src.plugin.liveness_signal(src.options):
        return "signal"
    if src.plugin.mode == "syslog":
        return "messages"
    if last_heartbeat is not None and (now or datetime.now(UTC)) - last_heartbeat <= (
        RECENT_HEARTBEAT
    ):
        return "heartbeat_unset"
    return "events"


def heartbeat_url(ingest_url: str) -> str:
    return ingest_url.rstrip("/") + "/heartbeat"


def heartbeat_step(ingest_url: str, token: str) -> SetupStep:
    """A cron line next to the tool: same address and certificate as the tool, so the
    beat fails exactly when sending would."""
    url = heartbeat_url(ingest_url)
    cacert = " --cacert /path/to/seetact.crt" if url.startswith("https://") else ""
    return SetupStep(
        title="Optional: a heartbeat, so a broken connection shows within minutes",
        kind="command",
        content=(
            "# On the machine where the tool runs, every 5 minutes (crontab -e). Then set\n"
            "# heartbeat_interval_s: 5m on this source: three missed beats make it stale.\n"
            f'*/5 * * * * curl -fsS -m 20 -X POST{cacert} -H "Authorization: Bearer {token}" '
            f"{url}"
        ),
    )
