# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Raw payload storage (data-model.md "Raw payloads").

One file per request under ``<data_dir>/raw/<date>/<id>.json``. Bodies over
256 KiB are never truncated into invalid JSON: a wrapper with size, SHA-256 and
a 16 KiB text prefix is stored instead.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

RAW_CAP = 256 * 1024
PREFIX_CAP = 16 * 1024


class RawStore:
    def __init__(self, root: Path) -> None:
        self.root = root

    def write(self, body: bytes, received_at: datetime) -> str:
        """Store a request body; returns the reference relative to the raw root."""
        rel = Path(received_at.strftime("%Y-%m-%d")) / f"{uuid.uuid4()}.json"
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if len(body) > RAW_CAP:
            content = json.dumps(
                {
                    "truncated": True,
                    "size": len(body),
                    "sha256": hashlib.sha256(body).hexdigest(),
                    "prefix": body[:PREFIX_CAP].decode("utf-8", errors="replace")[:PREFIX_CAP],
                }
            ).encode("utf-8")
        else:
            content = body
        path.write_bytes(content)
        path.chmod(0o600)
        return str(rel)

    def _path(self, ref: str) -> Path | None:
        path = (self.root / ref).resolve()
        return path if self.root.resolve() in path.parents else None  # never leave the root

    def read(self, ref: str) -> bytes | None:
        """A stored body, or None when it is gone (retention) or the reference is not ours."""
        path = self._path(ref)
        if path is None or not path.is_file():
            return None
        return path.read_bytes()

    def delete(self, ref: str) -> None:
        path = (self.root / ref).resolve()
        if self.root.resolve() in path.parents:  # refs are ours, but never leave the root
            path.unlink(missing_ok=True)

    def purge_before(self, cutoff: datetime) -> int:
        """Delete day folders that ended before ``cutoff``; returns the files removed."""
        removed = 0
        if not self.root.is_dir():
            return 0
        for day in self.root.iterdir():
            try:
                start = datetime.strptime(day.name, "%Y-%m-%d").replace(tzinfo=UTC)
            except ValueError:
                continue  # not ours
            if not day.is_dir() or day.is_symlink() or start + timedelta(days=1) > cutoff:
                continue
            for f in day.iterdir():
                if f.is_file() and not f.is_symlink():
                    f.unlink(missing_ok=True)
                    removed += 1
            with contextlib.suppress(OSError):  # something else in there: leave it
                day.rmdir()
        return removed
