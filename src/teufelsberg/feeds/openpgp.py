# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""OpenPGP detached-signature checks through Sequoia's ``sqv`` (ADR 0036).

``sqv`` runs as a separate process: Teufelsberg writes the keys, the signature
and the data to a private temporary folder, runs the program without a shell,
with a short timeout and a minimal environment, and reads the fingerprints it
prints for the certificates whose valid signature covers the data. The legacy
positional form (``sqv --keyring K SIG FILE``) is used: every packaged version
accepts it.
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import tempfile
from collections.abc import Sequence
from pathlib import Path

from teufelsberg.feeds.http import FeedError

TIMEOUT_S = 30.0
MAX_OUTPUT_BYTES = 64 * 1024
_FPR = re.compile(r"^(?:[0-9A-F]{40}|[0-9A-F]{64})$")


def normalise_fingerprint(value: object) -> str | None:
    """Upper-case hex without spaces (v4: 40 digits, v6: 64), or None."""
    text = re.sub(r"\s+", "", str(value or "")).upper().removeprefix("0X")
    return text if _FPR.match(text) else None


class Sqv:
    def __init__(self, path: str) -> None:
        self.path = path

    @classmethod
    def find(cls) -> Sqv | None:
        found = shutil.which("sqv")
        return cls(found) if found else None

    async def signers(self, keys: Sequence[bytes], signature: bytes, data: bytes) -> set[str]:
        """Fingerprints of the certificates (from ``keys``) whose valid signature covers
        ``data``; empty when the signature is not valid for any of them."""
        if not keys:
            return set()
        with tempfile.TemporaryDirectory(prefix="tb-sqv-") as tmp:
            folder = Path(tmp)
            args = [self.path]
            for n, key in enumerate(keys):
                path = folder / f"key{n}.pgp"
                path.write_bytes(key)
                args += ["--keyring", str(path)]
            sig, doc = folder / "document.sig", folder / "document"
            sig.write_bytes(signature)
            doc.write_bytes(data)
            proc = await asyncio.create_subprocess_exec(
                *args,
                str(sig),
                str(doc),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
                env={"PATH": os.defpath, "HOME": tmp, "LC_ALL": "C"},
            )
            try:
                out, _ = await asyncio.wait_for(proc.communicate(), TIMEOUT_S)
            except TimeoutError:
                proc.kill()
                await proc.wait()
                raise FeedError("the signature check timed out", code="verifier_timeout") from None
        if proc.returncode != 0:
            return set()
        lines = out[:MAX_OUTPUT_BYTES].decode("ascii", errors="replace").splitlines()
        return {f for f in (normalise_fingerprint(line) for line in lines) if f is not None}
