# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""What the sentinel remembers (ADR 0065): a small JSON file in its own volume, written
atomically. The maintenance window is a file of its own, written by
``seetact sentinel maintenance`` on the sentinel's node, read by the running service."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

STATE_FILE = "state.json"
MAINTENANCE_FILE = "maintenance.json"


@dataclass
class State:
    started_at: str | None = None  # when the sentinel first ran
    instance: str | None = None
    boot: str | None = None
    version: str | None = None
    certificate: str | None = None
    counter: int = -1
    last_at: str | None = None  # last valid heartbeat, received time
    interval_s: int = 60
    chains: dict[str, list[Any]] = field(default_factory=dict)  # chain -> [seq, head]
    sites: dict[str, dict[str, Any]] = field(default_factory=dict)
    open: dict[str, dict[str, Any]] = field(default_factory=dict)  # alarm key -> details
    outbox: list[dict[str, Any]] = field(default_factory=list)
    failed: int = 0  # deliveries given up after a day
    report_seq: int = 0
    last_report_at: str | None = None
    rejected: int = 0  # heartbeats refused (bad signature, replay, too old)
    channel_failures: dict[str, int] = field(default_factory=dict)  # failures in a row
    held: dict[str, dict[str, Any]] = field(default_factory=dict)  # "channel|kind" -> last, count
    last_test_at: str | None = None
    # anchoring: heads seen, one an hour per chain for a week: chain -> [[seq, head, at]]
    samples: dict[str, list[list[Any]]] = field(default_factory=dict)
    asked: list[dict[str, Any]] = field(default_factory=list)  # questions not answered yet
    last_asked_at: str | None = None
    trap: dict[str, dict[str, Any]] = field(default_factory=dict)  # decoy -> last alert, count
    beacon_seq: int = 0  # the sentinel's beacons, across its starts
    last_beacon_at: str | None = None
    # the vault share (ADR 0069): kept back after a compromise until a person releases it
    share_withheld: dict[str, Any] | None = None
    share_given: dict[str, str] = field(default_factory=dict)  # boot -> when, the last ten
    share_busy: dict[str, Any] | None = None  # a start waiting while another still beats
    # the watcher's view of the sentinel
    sentinel_boot: str | None = None
    sentinel_seq: int = -1


def load(directory: Path) -> State:
    path = directory / STATE_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return State()
    known = set(State.__dataclass_fields__)
    return State(**{k: v for k, v in data.items() if k in known})


def write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def save(state: State, directory: Path) -> None:
    write_json(directory / STATE_FILE, asdict(state))


def set_maintenance(directory: Path, until: datetime) -> None:
    write_json(directory / MAINTENANCE_FILE, {"until": until.isoformat()})


def maintenance_until(directory: Path) -> datetime | None:
    try:
        data = json.loads((directory / MAINTENANCE_FILE).read_text(encoding="utf-8"))
        return datetime.fromisoformat(str(data["until"]))
    except (FileNotFoundError, KeyError, ValueError, TypeError, json.JSONDecodeError):
        return None
