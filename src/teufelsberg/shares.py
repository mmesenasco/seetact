# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Shamir's secret sharing over GF(256), two of three (ADR 0069).

Each byte of the secret is the constant term of a line ``f(x) = s + c·x`` with a random
slope ``c``; share ``x`` (1, 2 or 3) holds ``f(x)`` for every byte. Any two points
rebuild the line, and one point alone is uniformly random: it says nothing about ``s``.
The field is the AES field (polynomial x⁸ + x⁴ + x³ + x + 1), as most implementations use.

A share travels as one line of text: ``seetact-share-1-<A|B|C>-<hex>-<check>-<sum>``.
``check`` identifies the whole key (an HMAC of it, never the key), so shares of another
split are refused; ``sum`` catches a share copied wrong.

Pure Python, no database, no vault: the sentinel imports it too.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

PREFIX = "seetact-share-1"
NAMES = {1: "A", 2: "B", 3: "C"}
CHECK_INFO = b"seetact-vault-share-check"


class ShareError(ValueError):
    pass


def gf_mul(a: int, b: int) -> int:
    """Multiplication in GF(2⁸) modulo x⁸ + x⁴ + x³ + x + 1 (0x11B)."""
    out = 0
    while b:
        if b & 1:
            out ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return out


def gf_inv(a: int) -> int:
    """The inverse of ``a``: a²⁵⁴, since a²⁵⁵ = 1 for every a ≠ 0."""
    if a == 0:
        raise ZeroDivisionError("0 has no inverse in GF(256)")
    out, power, exp = 1, a, 254
    while exp:
        if exp & 1:
            out = gf_mul(out, power)
        power = gf_mul(power, power)
        exp >>= 1
    return out


@dataclass(frozen=True)
class Share:
    x: int  # 1 (A), 2 (B) or 3 (C)
    data: bytes

    @property
    def name(self) -> str:
        return NAMES.get(self.x, str(self.x))


def split(secret: bytes, *, coefficients: bytes | None = None) -> list[Share]:
    """Three shares of ``secret``, any two of which rebuild it. ``coefficients`` only for
    tests: the slopes, one per byte; random otherwise."""
    if not secret:
        raise ShareError("nothing to split")
    slopes = coefficients if coefficients is not None else secrets.token_bytes(len(secret))
    if len(slopes) != len(secret):
        raise ShareError("one coefficient per byte")
    return [
        Share(x, bytes(s ^ gf_mul(c, x) for s, c in zip(secret, slopes, strict=True)))
        for x in (1, 2, 3)
    ]


def check_of(key: bytes) -> str:
    """Identifies the key a share belongs to, without revealing it."""
    return hmac.new(key, CHECK_INFO, hashlib.sha256).hexdigest()[:16]


def combine(shares: list[Share], *, check: str | None = None) -> bytes:
    """The secret from two (or more) shares; with ``check``, refused unless it is the key
    the shares were made from."""
    distinct = {s.x: s for s in shares}
    if len(distinct) < len(shares):
        raise ShareError("the same share was given twice; two different shares are needed")
    if len(distinct) < 2:
        raise ShareError("two different shares are needed to rebuild the key")
    (x1, s1), (x2, s2) = sorted(distinct.items())[:2]
    if len(s1.data) != len(s2.data):
        raise ShareError("the shares do not belong together (different lengths)")
    # Lagrange at 0 for two points: f(0) = y1·x2/(x1+x2) + y2·x1/(x1+x2) (+ is XOR)
    denom = gf_inv(x1 ^ x2)
    w1, w2 = gf_mul(x2, denom), gf_mul(x1, denom)
    secret = bytes(gf_mul(a, w1) ^ gf_mul(b, w2) for a, b in zip(s1.data, s2.data, strict=True))
    if check is not None and not hmac.compare_digest(check_of(secret), check):
        raise ShareError("the shares do not belong together: they come from different splits")
    return secret


def _sum(text: str) -> str:
    return hashlib.sha256(text.encode("ascii")).hexdigest()[:6]


def encode(share: Share, key: bytes) -> str:
    body = f"{PREFIX}-{share.name}-{share.data.hex()}-{check_of(key)}"
    return f"{body}-{_sum(body)}"


def decode(text: str) -> tuple[Share, str]:
    """A share and the check of the key it belongs to."""
    parts = text.strip().split("-")
    if len(parts) != 7 or "-".join(parts[:3]) != PREFIX:
        raise ShareError("this is not a seetact vault share")
    name, data, check, total = parts[3:]
    body = text.strip().rsplit("-", 1)[0]
    if not hmac.compare_digest(_sum(body), total):
        raise ShareError("this share is damaged: copy it again from where it is kept")
    x = {v: k for k, v in NAMES.items()}.get(name)
    if x is None:
        raise ShareError("this share has no valid name (A, B or C)")
    try:
        raw = bytes.fromhex(data)
    except ValueError as exc:
        raise ShareError("this share is damaged: copy it again from where it is kept") from exc
    return Share(x, raw), check
