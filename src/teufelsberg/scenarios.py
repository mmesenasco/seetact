# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""CrowdSec's public scenario catalogue, to explain CrowdSec events (ADR 0056).

CrowdSec publishes a label, a description, ATT&CK techniques and CVEs for every scenario
of its hub (MIT licence). seetact ships an extract of it in the package, so explanations
work offline from the first start, and refreshes it once a day while a CrowdSec source
exists. It is a core service like geolocation, not a source: it belongs to the whole
installation and never counts towards a site's confidence, the level or anything else.

A download that fails, is too large or does not look like the catalogue changes
nothing: the copy in use stays. A copy on disk that cannot be read is ignored in favour
of the one in the package. The text is third-party input: it is cleaned and cut here,
and escaped by the template.
"""

from __future__ import annotations

import contextlib
import gzip
import json
import os
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from typing import Any

import httpx2 as httpx

from teufelsberg.feeds.http import FeedError, get
from teufelsberg.logging import get_logger

log = get_logger(__name__)

URL = "https://hub-cdn.crowdsec.net/master/taxonomy/scenarios.json"
MAX_DOWNLOAD = 8 * 1024 * 1024  # about 0.5 MB in December 2026
MAX_ENTRIES = 20_000
MAX_LABEL = 120
MAX_DESCRIPTION = 400
INTERVAL_S = 24 * 3600
TIMEOUT_S = 60.0
NAME = re.compile(r"[A-Za-z0-9_.-]{1,60}/[A-Za-z0-9_.-]{1,100}")
TECHNIQUE = re.compile(r"(TA\d{4}):(T\d{4}(?:\.\d{3})?)")
CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_SPACE = re.compile(r"\s+")

# ATT&CK enterprise tactic IDs, as the catalogue writes them, to the names seetact uses
TACTICS = {
    "TA0043": "reconnaissance",
    "TA0042": "resource-development",
    "TA0001": "initial-access",
    "TA0002": "execution",
    "TA0003": "persistence",
    "TA0004": "privilege-escalation",
    "TA0005": "defense-evasion",
    "TA0006": "credential-access",
    "TA0007": "discovery",
    "TA0008": "lateral-movement",
    "TA0009": "collection",
    "TA0011": "command-and-control",
    "TA0010": "exfiltration",
    "TA0040": "impact",
}


@dataclass(frozen=True)
class Scenario:
    name: str
    label: str | None
    description: str | None
    tactics: tuple[str, ...]  # seetact's tactic names, in kill-chain order of first mention
    cves: tuple[str, ...]


def _clean(value: Any, limit: int) -> str | None:
    if not isinstance(value, str):
        return None
    s = _SPACE.sub(" ", _CONTROL.sub(" ", value)).strip()
    if not s:
        return None
    return s if len(s) <= limit else s[: limit - 1].rstrip() + "…"


def _entry(name: Any, raw: Any) -> Scenario | None:
    if not isinstance(name, str) or not NAME.fullmatch(name) or not isinstance(raw, Mapping):
        return None
    tactics: list[str] = []
    attacks = raw.get("mitre_attacks")
    for item in attacks if isinstance(attacks, list) else []:
        found = TECHNIQUE.fullmatch(item) if isinstance(item, str) else None
        tactic = TACTICS.get(found.group(1)) if found else None
        if tactic and tactic not in tactics:
            tactics.append(tactic)
    named = raw.get("tactics")  # the extract in the package keeps the names
    for tactic in named if isinstance(named, list) else []:
        if tactic in TACTICS.values() and tactic not in tactics:
            tactics.append(tactic)
    listed = raw.get("cves")
    cves = tuple(
        dict.fromkeys(
            c
            for c in (listed if isinstance(listed, list) else [])
            if isinstance(c, str) and CVE.fullmatch(c)
        )
    )[:5]
    label, description = (
        _clean(raw.get("label"), MAX_LABEL),
        _clean(raw.get("description"), MAX_DESCRIPTION),
    )
    if label is None and description is None:
        return None
    return Scenario(name, label, description, tuple(tactics[:4]), cves)


def parse(body: bytes) -> dict[str, Scenario]:
    """The catalogue as CrowdSec publishes it, or seetact's extract of it (same shape)."""
    try:
        data = json.loads(body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise FeedError("the scenario catalogue is not JSON", code="not_json") from exc
    if isinstance(data, Mapping) and isinstance(data.get("scenarios"), Mapping):
        data = data["scenarios"]  # the extract in the package
    if not isinstance(data, Mapping):
        raise FeedError("the scenario catalogue is not an object", code="invalid_catalogue")
    if len(data) > MAX_ENTRIES:
        raise FeedError("the scenario catalogue has too many entries", code="too_large")
    found = {s.name: s for s in (_entry(k, v) for k, v in data.items()) if s is not None}
    if not found:
        raise FeedError("the scenario catalogue lists no scenarios", code="empty_catalogue")
    return found


def extract(scenarios: Mapping[str, Scenario]) -> dict[str, Any]:
    """What seetact keeps: only what an explanation shows (scripts/crowdsec_scenarios.py)."""
    out: dict[str, Any] = {}
    for name in sorted(scenarios):
        s = scenarios[name]
        entry: dict[str, Any] = {}
        if s.label:
            entry["label"] = s.label
        if s.description:
            entry["description"] = s.description
        if s.tactics:
            entry["tactics"] = list(s.tactics)
        if s.cves:
            entry["cves"] = list(s.cves)
        out[name] = entry
    return out


def bundled() -> bytes:
    return gzip.decompress(
        (resources.files("teufelsberg.data") / "crowdsec_scenarios.json.gz").read_bytes()
    )


class ScenarioCatalogue:
    def __init__(self, data_dir: Path) -> None:
        self.dir = Path(data_dir) / "crowdsec"
        self._entries: dict[str, Scenario] = {}
        self.origin = "none"  # "package" or "download"
        self.updated_at: datetime | None = None
        self.last_error: str | None = None
        self.checked_at: datetime | None = None

    @property
    def path(self) -> Path:
        return self.dir / "scenarios.json"

    def load(self) -> None:
        """The downloaded copy if it reads, otherwise the one in the package."""
        try:
            if self.path.is_file():
                self._entries = parse(self.path.read_bytes())
                self.origin = "download"
                self.updated_at = datetime.fromtimestamp(self.path.stat().st_mtime, UTC)
                return
        except (OSError, FeedError) as exc:
            log.warning("scenarios_cache_unreadable", error=type(exc).__name__)
        try:
            self._entries = parse(bundled())
            self.origin = "package"
        except (OSError, FeedError) as exc:  # a broken package: explanations fall back
            log.warning("scenarios_package_unreadable", error=type(exc).__name__)
            self._entries = {}

    def has_tactics(self) -> bool:
        """Whether any scenario of the catalogue names an ATT&CK tactic: the live display
        then places CrowdSec's alerts on the kill chain (ADR 0056)."""
        return any(s.tactics for s in self._entries.values())

    def lookup(self, name: Any) -> Scenario | None:
        if not isinstance(name, str) or len(name) > 200:
            return None
        return self._entries.get(name)

    def __len__(self) -> int:
        return len(self._entries)

    def status(self) -> dict[str, Any]:
        return {
            "origin": self.origin,
            "scenarios": len(self._entries),
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "checked_at": self.checked_at.isoformat() if self.checked_at else None,
            "last_error": self.last_error,
        }

    async def update(self, http: httpx.AsyncClient, now: datetime) -> bool:
        """Download the catalogue; on any failure keep the copy in use. True when replaced."""
        self.checked_at = now
        try:
            body = await get(http, URL, MAX_DOWNLOAD)
            entries = parse(body)
        except FeedError as exc:
            self.last_error = exc.code
            log.warning("scenarios_update_failed", code=exc.code)
            return False
        self.dir.mkdir(parents=True, exist_ok=True)
        part = self.path.with_suffix(".part")
        try:
            part.write_bytes(body)
            os.replace(part, self.path)
        except OSError as exc:  # kept in memory anyway
            log.warning("scenarios_cache_not_written", error=type(exc).__name__)
            with contextlib.suppress(OSError):
                part.unlink()
        self._entries = entries
        self.origin, self.updated_at, self.last_error = "download", now, None
        log.info("scenarios_updated", scenarios=len(entries))
        return True


def client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=TIMEOUT_S,
        follow_redirects=True,
        max_redirects=3,
        headers={"User-Agent": "teufelsberg-scenarios"},
    )


async def run_loop(
    catalogue: ScenarioCatalogue,
    wanted: Callable[[], bool],
    pause: Callable[[float], Any],
    first_delay_s: float = 90.0,
) -> None:
    """Once a day, only while a CrowdSec source exists; the first check after a delay."""
    if await pause(first_delay_s):
        return
    async with client() as http:
        while True:
            try:
                if wanted():
                    await catalogue.update(http, datetime.now(UTC))
            except Exception:
                log.exception("scenarios_update_crashed")
            if await pause(INTERVAL_S):
                return
