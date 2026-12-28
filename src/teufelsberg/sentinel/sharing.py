# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The sentinel's share of a split vault key (ADR 0069): how it is kept, and how it
travels to one start of seetact.

**Kept** in the sentinel's state folder, sealed with AES-GCM under a key derived from the
sentinel's secret file: its volume alone does not give the share.

**Travels** encrypted for one start: seetact makes an X25519 key pair at start and sends
the public half in a signed request; the sentinel answers with its own one-time public
key and the share sealed under HKDF(X25519 shared secret), the start's id as associated
data. Someone who records the exchange, or replays the request, cannot open the answer:
only the start that made the private key can.

No database, no vault: only ``cryptography``, as the rest of seetact.
"""

from __future__ import annotations

import base64
import json
import secrets
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from teufelsberg.sentinel import state as store

SHARE_FILE = "vault-share.json"
STORE_INFO = b"seetact-sentinel-share-store/1"
TRANSIT_INFO = b"seetact-vault-share-transit/1"


class SharingError(ValueError):
    pass


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _unb64(text: str, size: int | None = None) -> bytes:
    try:
        raw = base64.b64decode(text, validate=True)
    except ValueError as exc:
        raise SharingError("not base64") from exc
    if size is not None and len(raw) != size:
        raise SharingError("wrong length")
    return raw


def _hkdf(material: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(material)


# --- kept on the sentinel's node ------------------------------------------------------------


def store_share(state_dir: Path, secret: bytes, text: str) -> None:
    nonce = secrets.token_bytes(12)
    sealed = AESGCM(_hkdf(secret, STORE_INFO)).encrypt(nonce, text.encode("ascii"), STORE_INFO)
    store.write_json(state_dir / SHARE_FILE, {"nonce": _b64(nonce), "sealed": _b64(sealed)})
    (state_dir / SHARE_FILE).chmod(0o600)


def load_share(state_dir: Path, secret: bytes) -> str | None:
    """The share, or None when there is none; an error when the secret does not open it."""
    try:
        data = json.loads((state_dir / SHARE_FILE).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except json.JSONDecodeError as exc:
        raise SharingError("the stored share is damaged") from exc
    try:
        clear = AESGCM(_hkdf(secret, STORE_INFO)).decrypt(
            _unb64(str(data["nonce"]), 12), _unb64(str(data["sealed"])), STORE_INFO
        )
    except (InvalidTag, KeyError, TypeError) as exc:
        raise SharingError("the stored share does not open with this sentinel's secret") from exc
    return clear.decode("ascii")


# --- in transit ------------------------------------------------------------------------------


def new_requester() -> tuple[X25519PrivateKey, str]:
    """seetact's one-time key pair for this start, and the public half to send."""
    private = X25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return private, _b64(public)


def seal_for(requester: str, boot: str, text: str) -> dict[str, Any]:
    """The sentinel's answer: its one-time public key and the share sealed for ``boot``."""
    try:
        their = X25519PublicKey.from_public_bytes(_unb64(requester, 32))
    except ValueError as exc:
        raise SharingError("not an X25519 public key") from exc
    mine = X25519PrivateKey.generate()
    shared = mine.exchange(their)
    nonce = secrets.token_bytes(12)
    sealed = AESGCM(_hkdf(shared, TRANSIT_INFO)).encrypt(
        nonce, text.encode("ascii"), boot.encode("ascii")
    )
    public = mine.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return {"key": _b64(public), "nonce": _b64(nonce), "sealed": _b64(sealed)}


def open_from(private: X25519PrivateKey, boot: str, answer: dict[str, Any]) -> str:
    """The share, from the sentinel's answer to this start's request."""
    try:
        theirs = X25519PublicKey.from_public_bytes(_unb64(str(answer["key"]), 32))
        shared = private.exchange(theirs)
        clear = AESGCM(_hkdf(shared, TRANSIT_INFO)).decrypt(
            _unb64(str(answer["nonce"]), 12), _unb64(str(answer["sealed"])), boot.encode("ascii")
        )
    except (InvalidTag, KeyError, TypeError, ValueError) as exc:
        raise SharingError("the sentinel's answer does not open for this start") from exc
    return clear.decode("ascii")
