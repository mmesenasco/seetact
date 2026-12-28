# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The heartbeat seetact sends to its sentinel (ADR 0065), and its signature.

``teufelsberg.heartbeat/1``: who is speaking (an instance id, an id for this start, the
version, a counter), the head of every evidence chain, the level and confidence of every
site, the fingerprint of the certificate served, and a summary of the new events about
seetact itself. No address, name or account: nothing personal crosses.

The sentinel's reply carries questions (anchoring): the hash of an entry it saw as a head
earlier, which seetact answers on its next heartbeat. A chain rebuilt with a consistent
head still has another hash at that entry.

The signature is the notification webhook's: ``v1=`` + hex HMAC-SHA256 over
``timestamp.body``, with the secret both services share.
"""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

SCHEMA = "teufelsberg.heartbeat/1"
SIGNATURE_HEADER = "X-Teufelsberg-Signature"
TIMESTAMP_HEADER = "X-Teufelsberg-Timestamp"
MAX_BODY = 64 * 1024
MAX_SKEW_S = 300


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ChainHeadIn(_Strict):
    seq: int = Field(ge=0)
    head: str = Field(pattern=r"^[0-9a-f]{64}$")


class SiteStateIn(_Strict):
    level: int | None = Field(default=None, ge=1, le=5)
    confidence: str = Field(max_length=20)


class SignalSummary(_Strict):
    """New events about seetact itself of one type: the sites they went to, how many."""

    type: str = Field(pattern=r"^seetact\.[a-z_.]{1,72}$")
    sites: list[str] = Field(max_length=50)
    count: int = Field(ge=1)


class Question(_Strict):
    """The sentinel asks for the hash of an entry it saw as a head earlier (anchoring)."""

    chain: str = Field(min_length=1, max_length=64)
    seq: int = Field(ge=1)


class Answer(_Strict):
    """seetact's answer, on its next heartbeat: the entry's hash, or None when there is no
    such entry; ``truncated`` when retention removed it (it is older than the chain's
    first entry kept)."""

    chain: str = Field(min_length=1, max_length=64)
    seq: int = Field(ge=1)
    hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    truncated: bool = False


class Reply(_Strict):
    """What the sentinel answers to a heartbeat, signed with the same secret."""

    schema_: Literal["teufelsberg.sentinel-reply/1"] = Field(
        default="teufelsberg.sentinel-reply/1", alias="schema"
    )
    ask: list[Question] = Field(default_factory=list, max_length=4)


REPLY_SCHEMA = "teufelsberg.sentinel-reply/1"


class Heartbeat(_Strict):
    schema_: Literal["teufelsberg.heartbeat/1"] = Field(alias="schema")
    instance: str = Field(min_length=8, max_length=64)
    boot: str = Field(min_length=8, max_length=64)
    version: str = Field(max_length=40)
    counter: int = Field(ge=0)
    sent_at: datetime
    interval_s: int = Field(ge=5, le=3600)
    chains: dict[str, ChainHeadIn] = Field(max_length=1000)
    sites: dict[str, SiteStateIn] = Field(max_length=500)
    certificate: str | None = Field(default=None, max_length=100)
    signals: list[SignalSummary] = Field(default_factory=list, max_length=100)
    answers: list[Answer] = Field(default_factory=list, max_length=4)


def sign(secret: bytes, timestamp: str, body: bytes) -> str:
    mac = hmac.new(secret, timestamp.encode() + b"." + body, hashlib.sha256)
    return "v1=" + mac.hexdigest()


def verify(secret: bytes, timestamp: str, body: bytes, signature: str, now: float) -> bool:
    """The signature matches and the timestamp is within five minutes of ``now``."""
    try:
        sent = int(timestamp)
    except ValueError:
        return False
    if abs(now - sent) > MAX_SKEW_S:
        return False
    return hmac.compare_digest(sign(secret, timestamp, body), signature)


# --- the vault share (ADR 0069) ------------------------------------------------------------

SHARE_REQUEST_SCHEMA = "teufelsberg.share-request/1"
SHARE_SCHEMA = "teufelsberg.share/1"


class ShareRequest(_Strict):
    """One start of seetact asks for the sentinel's share, with a public key it made for
    itself; signed like a heartbeat."""

    schema_: Literal["teufelsberg.share-request/1"] = Field(alias="schema")
    boot: str = Field(pattern=r"^[0-9a-f]{8,64}$")
    sent_at: datetime
    key: str = Field(min_length=44, max_length=44)  # X25519 public key, base64


class ShareAnswer(_Strict):
    """The share sealed for that start (``teufelsberg.sentinel.sharing``), or why not."""

    schema_: Literal["teufelsberg.share/1"] = Field(default="teufelsberg.share/1", alias="schema")
    boot: str = Field(pattern=r"^[0-9a-f]{8,64}$")
    key: str | None = Field(default=None, min_length=44, max_length=44)
    nonce: str | None = Field(default=None, max_length=24)
    sealed: str | None = Field(default=None, max_length=400)
    # withheld | busy | none: kept back after a compromise, another start still beating,
    # or no share kept here
    refused: Literal["withheld", "busy", "none"] | None = None
