# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Syslog headers: RFC 5424, RFC 3164, or none. Tolerant, because real devices are not.

Everything here is attacker-controlled. Parsing never fails: a header that cannot
be read leaves the whole text as the message body. Control characters other than
tab become spaces, so nothing downstream sees a forged line break.
"""

from __future__ import annotations

import re

from teufelsberg.plugins.api import SyslogMessage

_PRI = re.compile(r"^<(\d{1,3})>")
_5424 = re.compile(
    r"^1 (?P<ts>\S+) (?P<host>\S+) (?P<app>\S+) (?P<proc>\S+) (?P<msgid>\S+) (?P<rest>.*)$", re.S
)
_3164 = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (?P<host>\S+) (?P<rest>.*)$", re.S
)
_TAG = re.compile(r"^(?P<app>[^\s\[:]{1,48})(?:\[(?P<proc>[^\]\s]{1,32})\])?: ?(?P<msg>.*)$", re.S)
_BODY_PREFIXES = ("CEF:", "LEEF:", "{")
_CTRL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")


def _clean(text: str) -> str:
    return _CTRL.sub(" ", text)


def _nil(value: str) -> str | None:
    return None if value == "-" else value[:255]


def _structured_data(rest: str) -> tuple[str | None, str]:
    """Split RFC 5424 STRUCTURED-DATA ("-" or one or more [..] elements) from MSG."""
    if rest.startswith("-"):
        return None, rest[2:] if rest.startswith("- ") else rest[1:]
    if not rest.startswith("["):
        return None, rest
    i, depth, escaped = 0, 0, False
    while i < len(rest):
        ch = rest[i]
        if escaped:
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0 and (i + 1 == len(rest) or rest[i + 1] != "["):
                sd, msg = rest[: i + 1], rest[i + 1 :]
                return sd[:8192], msg[1:] if msg.startswith(" ") else msg
        i += 1
    return None, rest  # unbalanced: keep everything as the message


def parse(raw: bytes, *, truncated: bool = False) -> SyslogMessage:
    text = raw.decode("utf-8", errors="replace")
    text = text.removeprefix("\ufeff").rstrip("\r\n")
    facility = severity = None
    m = _PRI.match(text)
    if m and int(m.group(1)) <= 191:
        pri = int(m.group(1))
        facility, severity = pri // 8, pri % 8
        text = text[m.end() :]
    m5 = _5424.match(text)
    if m5:
        sd, msg = _structured_data(m5.group("rest"))
        return SyslogMessage(
            message=_clean(msg.removeprefix("\ufeff")),
            format="rfc5424",
            facility=facility,
            severity=severity,
            timestamp=_nil(m5.group("ts")),
            hostname=_nil(_clean(m5.group("host"))),
            app_name=_nil(_clean(m5.group("app"))),
            procid=_nil(_clean(m5.group("proc"))),
            msgid=_nil(_clean(m5.group("msgid"))),
            structured_data=None if sd is None else _clean(sd),
            truncated=truncated,
        )
    m3 = _3164.match(text)
    if m3:
        rest = m3.group("rest")
        # "CEF:0|..." and "LEEF:1.0|..." look like a "TAG:" but are the body (FortiGate
        # sends CEF after an RFC 3164 header with no tag).
        tag = None if rest.startswith(_BODY_PREFIXES) else _TAG.match(rest)
        return SyslogMessage(
            message=_clean(tag.group("msg") if tag else rest),
            format="rfc3164",
            facility=facility,
            severity=severity,
            timestamp=m3.group("ts"),
            hostname=_clean(m3.group("host"))[:255],
            app_name=_clean(tag.group("app")) if tag else None,
            procid=_clean(tag.group("proc")) if tag and tag.group("proc") else None,
            truncated=truncated,
        )
    return SyslogMessage(
        message=_clean(text), facility=facility, severity=severity, truncated=truncated
    )
