# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Stream framing for syslog over TCP and TLS (RFC 6587).

Octet counting (``LEN SP MSG``) when a frame starts with a digit, newline
framing otherwise; both can appear on one connection. A message longer than the
cap is cut and marked as truncated, and the rest of it is skipped: it never
becomes a second message.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator

MAX_LENGTH_DIGITS = 9


class FramingError(ValueError):
    pass


async def frames(
    reader: asyncio.StreamReader, cap: int, idle_timeout_s: float
) -> AsyncIterator[tuple[bytes, bool]]:
    """Yield ``(message, truncated)`` until the peer closes or stays idle too long."""
    buf = bytearray()

    async def more() -> bool:
        chunk = await asyncio.wait_for(reader.read(65536), idle_timeout_s)
        if not chunk:
            return False
        buf.extend(chunk)
        return True

    while True:
        while not buf:
            if not await more():
                return
        if buf[:1].isdigit():
            while b" " not in buf[: MAX_LENGTH_DIGITS + 1]:
                if len(buf) > MAX_LENGTH_DIGITS or not await more():
                    raise FramingError("bad octet count")
            head, _, _ = bytes(buf[: MAX_LENGTH_DIGITS + 1]).partition(b" ")
            if not head.isdigit():
                raise FramingError("bad octet count")
            length = int(head)
            del buf[: len(head) + 1]
            keep = min(length, cap)
            while len(buf) < keep:
                if not await more():
                    return
            message = bytes(buf[:keep])
            del buf[:keep]
            skip = length - keep
            while skip > 0:
                if not buf and not await more():
                    return
                n = min(skip, len(buf))
                del buf[:n]
                skip -= n
            yield message, length > cap
        else:
            truncated = False
            while b"\n" not in buf:
                if len(buf) > cap:
                    truncated = True
                    message = bytes(buf[:cap])
                    buf.clear()
                    while True:  # skip to the end of this line
                        if not await more():
                            yield message, True
                            return
                        nl = buf.find(b"\n")
                        if nl >= 0:
                            del buf[: nl + 1]
                            break
                        buf.clear()
                    yield message, True
                    break
                if not await more():
                    if buf:
                        line = bytes(buf[:cap])
                        buf.clear()
                        yield line.rstrip(b"\r"), len(line) >= cap
                    return
            if truncated:
                continue
            nl = buf.index(b"\n")
            line = bytes(buf[:nl]).rstrip(b"\r")
            del buf[: nl + 1]
            if line:
                yield line[:cap], len(line) > cap
