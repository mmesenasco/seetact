# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""JSONL export of one site (ADR 0012, 0013).

One JSON object per line, for a SIEM to archive or for an offline replay:

1. a header: ``{"type": "export", "format": "teufelsberg-export", "version": 1, ...}``;
2. ``event`` records (operational data, within event retention);
3. ``engine_input`` records (the input log, as the engine consumed it);
4. ``level_change``, ``confidence_change`` and ``audit`` records of the site's
   evidence chain, with ``seq``, ``prev_hash`` and ``row_hash`` exactly as stored;
5. a trailer: ``{"type": "end", "counts": {...}, "sha256": ...}``, the SHA-256 of
   every line before it, so a truncated or edited file is recognised.

**Personal data is left out by default.** Addresses in events and engine inputs
become keyed pseudonyms (``ps:…``, stable within this export and the vault key),
other address-looking strings in attributes become ``<ip>``, free text written by
a person (a dismissal reason) is dropped, and evidence keeps its vault tokens.
With ``include_personal_data`` the clear values are exported, and the vault
tokens of the evidence are resolved in a ``resolved`` map next to the record
(the record itself stays as stored, so its hash can still be checked). Either
way the export is audited on the site's chain (``export.created``).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Any, cast

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg import __version__
from teufelsberg.db.models import (
    AuditEntry,
    ChainHead,
    ConfidenceChange,
    EngineInput,
    Event,
    LevelChange,
    Site,
    Source,
)
from teufelsberg.plugins.api import redact_ips
from teufelsberg.vault import TOKEN_PREFIX, Vault

FORMAT = "teufelsberg-export"
VERSION = 1
PSEUDONYM_PREFIX = "ps:"


def _iso(at: datetime | None) -> str | None:
    return None if at is None else at.isoformat().replace("+00:00", "Z")


def _line(record: dict[str, Any]) -> str:
    return json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


@dataclass
class Exporter:
    """Builds the lines of one site's export; ``lines()`` yields them, trailer last."""

    vault: Vault
    site_id: str
    personal_data: bool = False

    def pseudonym(self, value: str | None) -> str | None:
        if value is None or self.personal_data:
            return value
        try:
            norm = ipaddress.ip_address(value.strip()).compressed
        except ValueError:
            norm = value
        return PSEUDONYM_PREFIX + self.vault.keyed_hash(self.site_id, "export", norm)[:24]

    def _target(self, value: str | None) -> str | None:
        if value is None or self.personal_data:
            return value
        try:
            ipaddress.ip_address(value.strip())
        except ValueError:
            return value  # a service or host name, not an address
        return self.pseudonym(value)

    def _attributes(self, attrs: dict[str, Any]) -> dict[str, Any]:
        if self.personal_data:
            return attrs

        def clean(v: Any) -> Any:
            if isinstance(v, str):
                return redact_ips(v)
            if isinstance(v, list):
                return [clean(x) for x in v]
            if isinstance(v, dict):
                return {k: clean(x) for k, x in v.items()}
            return v

        return {k: clean(v) for k, v in attrs.items()}

    def event(self, e: Event, source: str) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "type": "event",
            "id": e.id,
            "source": source,
            "received_at": _iso(e.received_at),
            "observed_at": _iso(e.observed_at),
            "last_seen_at": _iso(e.last_seen_at),
            "count": e.count,
            "category": e.category,
            "event_type": e.type,
            "severity": e.severity,
            "actor": self.pseudonym(e.actor),
            "actor_internal": e.actor_internal,
            "peer": self.pseudonym(e.peer),  # handled like the actor (ADR 0040)
            "target": self._target(e.target),
            "attributes": self._attributes(e.attributes),
            "dismissed": None,
        }
        if e.dismissed_at is not None:
            rec["dismissed"] = {
                "at": _iso(e.dismissed_at),
                "category": e.dismissed_category,
                "by": e.dismissed_by,  # a user ID, never a login
            }
            if self.personal_data:
                rec["dismissed"]["reason"] = e.dismissed_reason
        return rec

    def engine_input(self, r: EngineInput) -> dict[str, Any]:
        payload = dict(r.payload)
        if r.kind == "event":
            payload["actor"] = self.pseudonym(payload.get("actor"))
            if payload.get("peer") is not None:
                payload["peer"] = self.pseudonym(payload.get("peer"))
            payload["target"] = self._target(payload.get("target"))
        return {
            "type": "engine_input",
            "seq": r.seq,
            "at": _iso(r.at),
            "kind": r.kind,
            "payload": payload,
            "config_version": r.config_version,
        }

    @staticmethod
    def evidence(kind: str, row: Any) -> dict[str, Any]:
        rec: dict[str, Any] = {"type": kind, "chain_id": row.chain_id, "seq": row.seq}
        for name in row.chain_fields:
            value = getattr(row, name)
            rec[name] = _iso(value) if isinstance(value, datetime) else value
        rec["prev_hash"] = row.prev_hash
        rec["row_hash"] = row.row_hash
        return rec

    async def _resolve(self, s: AsyncSession, rec: dict[str, Any]) -> None:
        refs: set[str] = set()

        def walk(v: Any) -> None:
            if isinstance(v, str) and v.startswith(TOKEN_PREFIX):
                refs.add(v)
            elif isinstance(v, list):
                for x in v:
                    walk(x)
            elif isinstance(v, dict):
                for x in v.values():
                    walk(x)

        walk(rec)
        if refs:
            rec["resolved"] = {ref: await self.vault.resolve(s, ref) for ref in sorted(refs)}

    async def records(
        self, s: AsyncSession, since: datetime | None, until: datetime | None
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []

        def window(col: Any) -> list[Any]:
            conds = []
            if since is not None:
                conds.append(col >= since)
            if until is not None:
                conds.append(col < until)
            return conds

        names = dict((await s.execute(select(Source.id, Source.config_ref))).all())
        events = (
            await s.scalars(
                select(Event)
                .where(Event.site_id == self.site_id, *window(Event.received_at))
                .order_by(Event.received_at, Event.id)
            )
        ).all()
        for e in events:
            rec = self.event(e, names.get(e.source_id, e.source_id))
            if self.personal_data:
                await self._resolve(s, rec)  # accounts named by identity sources (ADR 0034)
            out.append(rec)
        inputs = (
            await s.scalars(
                select(EngineInput)
                .where(EngineInput.site_id == self.site_id, *window(EngineInput.at))
                .order_by(EngineInput.seq)
            )
        ).all()
        out += [self.engine_input(r) for r in inputs]
        evidence: list[tuple[int, dict[str, Any]]] = []
        models: tuple[tuple[str, type[AuditEntry | LevelChange | ConfidenceChange]], ...] = (
            ("level_change", LevelChange),
            ("confidence_change", ConfidenceChange),
            ("audit", AuditEntry),
        )
        for kind, model in models:
            rows = cast(
                "list[AuditEntry | LevelChange | ConfidenceChange]",
                (
                    await s.scalars(
                        select(model).where(model.chain_id == self.site_id, *window(model.at))
                    )
                ).all(),
            )
            evidence += [(r.seq, self.evidence(kind, r)) for r in rows]
        evidence.sort(key=lambda x: x[0])
        for _, rec in evidence:
            if self.personal_data:
                await self._resolve(s, rec)
            out.append(rec)
        return out

    async def header(
        self, s: AsyncSession, since: datetime | None, until: datetime | None, now: datetime
    ) -> dict[str, Any]:
        site = await s.get(Site, self.site_id)
        head = await s.get(ChainHead, self.site_id)
        return {
            "type": "export",
            "format": FORMAT,
            "version": VERSION,
            "app_version": __version__,
            "site": site.name if site else self.site_id,
            "site_id": self.site_id,
            "generated_at": _iso(now),
            "since": _iso(since),
            "until": _iso(until),
            "personal_data": self.personal_data,
            "chain_head": None if head is None else {"seq": head.seq, "hash": head.head_hash},
        }


def lines(header: dict[str, Any], records: list[dict[str, Any]]) -> Iterator[str]:
    """The file's lines (each without its newline), trailer last."""
    h = hashlib.sha256()
    counts: dict[str, int] = {}
    for rec in [header, *records]:
        line = _line(rec)
        h.update(line.encode("utf-8") + b"\n")
        if rec["type"] != "export":
            counts[rec["type"]] = counts.get(rec["type"], 0) + 1
        yield line
    yield _line({"type": "end", "counts": counts, "sha256": h.hexdigest()})


class ExportFileError(ValueError):
    pass


def read(text: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Parse and check an export: format, version, and the trailer's digest."""
    raw = text.splitlines()
    if len(raw) < 2:
        raise ExportFileError("not an export: too short")
    try:
        header = json.loads(raw[0])
        trailer = json.loads(raw[-1])
    except ValueError as exc:
        raise ExportFileError(f"not an export: {exc}") from None
    if header.get("type") != "export" or header.get("format") != FORMAT:
        raise ExportFileError("not a seetact export")
    if header.get("version") != VERSION:
        raise ExportFileError(f"unsupported export version {header.get('version')!r}")
    if trailer.get("type") != "end":
        raise ExportFileError("the file is truncated: no trailer")
    digest = hashlib.sha256("".join(line + "\n" for line in raw[:-1]).encode("utf-8")).hexdigest()
    if digest != trailer.get("sha256"):
        raise ExportFileError("the file was changed after export: its digest does not match")
    try:
        records = [json.loads(line) for line in raw[1:-1]]
    except ValueError as exc:
        raise ExportFileError(f"bad record: {exc}") from None
    return header, records
