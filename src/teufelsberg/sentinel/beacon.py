# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The sentinel's beacon (ADR 0065): one signed line the watcher expects, small enough
for a radio or an SMS, the same over every transport.

``SEETACT-BEACON 1 <boot> <seq> <unix time> <open alarms> v1=<mac>`` where ``boot`` names
this start of the sentinel (8 hex), ``seq`` counts beacons across starts, and ``mac`` is
the first 32 hex of HMAC-SHA256 over everything before it, with a secret that only the
sentinel and the watcher share (not the heartbeat's: whoever controls seetact knows that
one, and must not be able to speak for the sentinel).
"""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass

PREFIX = "SEETACT-BEACON 1"
MAX_LENGTH = 120
_LINE = re.compile(
    r"^SEETACT-BEACON 1 (?P<boot>[0-9a-f]{8}) (?P<seq>\d{1,12}) (?P<at>\d{1,12}) "
    r"(?P<open>\d{1,6}) v1=(?P<mac>[0-9a-f]{32})$"
)


@dataclass(frozen=True)
class Beacon:
    boot: str
    seq: int
    at: int  # unix seconds
    open_alarms: int


def _mac(secret: bytes, text: str) -> str:
    return hmac.new(secret, text.encode("ascii"), hashlib.sha256).hexdigest()[:32]


def make(secret: bytes, beacon: Beacon) -> str:
    text = f"{PREFIX} {beacon.boot} {beacon.seq} {beacon.at} {beacon.open_alarms}"
    return f"{text} v1={_mac(secret, text)}"


def find(text: str) -> str | None:
    """The beacon line inside a message: alone, in a webhook's JSON, or in a file."""
    at = text.find(PREFIX)
    if at < 0:
        return None
    return re.split(r'["\s\\]{2,}|["\\\r\n]', text[at : at + MAX_LENGTH])[0].strip()


def read(secret: bytes, line: str) -> Beacon | None:
    """The beacon, if the line is one and its signature is right."""
    m = _LINE.match(line.strip())
    if m is None:
        return None
    text = line.strip().rsplit(" v1=", 1)[0]
    if not hmac.compare_digest(_mac(secret, text), m.group("mac")):
        return None
    return Beacon(m.group("boot"), int(m.group("seq")), int(m.group("at")), int(m.group("open")))
