# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""OpenCanary log record → Teufelsberg event.

Record shape and logtype codes follow OpenCanary 0.9.10: ``opencanary/logger.py``
(``LoggerBase.LOG_*`` and ``sanitizeLog``) and ``opencanary/modules/__init__.py``
(``CanaryService.log``). Every honeypot interaction is suspicious by definition;
severities order intent: a decoy credential used > file access > login attempt >
connection or scan > banner.

Personal data: attempted passwords are **dropped** (they may be real credentials
typed at the wrong host). Usernames go to ``EventIn.personal``, which the core
stores only as a keyed pseudonym. The source address is the ``actor`` and appears
nowhere else; other values are IP-redacted and size-capped.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from teufelsberg.plugins.api import EventIn, redact_ips

# logtype -> (service, action, severity). Codes 1000-1006 are the canary's own messages.
LOGTYPES: dict[int, tuple[str, str, int]] = {
    1003: ("base", "error", 20),
    2000: ("ftp", "login_attempt", 70),
    2001: ("ftp", "auth_initiated", 55),
    3000: ("http", "get", 45),
    3001: ("http", "login_attempt", 70),
    3002: ("http", "unimplemented_method", 45),
    3003: ("http", "redirect", 40),
    4000: ("ssh", "new_connection", 50),
    4001: ("ssh", "remote_version_sent", 50),
    4002: ("ssh", "login_attempt", 70),
    5000: ("smb", "file_open", 85),
    5001: ("portscan", "syn", 45),
    5002: ("portscan", "nmap_os", 55),
    5003: ("portscan", "nmap_null", 55),
    5004: ("portscan", "nmap_xmas", 55),
    5005: ("portscan", "nmap_fin", 55),
    6001: ("telnet", "login_attempt", 70),
    6002: ("telnet", "connection", 50),
    7001: ("httpproxy", "login_attempt", 70),
    8001: ("mysql", "login_attempt", 70),
    9001: ("mssql", "login_sqlauth", 70),
    9002: ("mssql", "login_winauth", 70),
    9003: ("mysql", "connection", 50),
    10001: ("tftp", "request", 55),
    11001: ("ntp", "monlist", 55),
    12001: ("vnc", "login_attempt", 70),
    13001: ("snmp", "command", 55),
    14001: ("rdp", "login_attempt", 70),
    15001: ("sip", "request", 55),
    16001: ("git", "clone", 65),
    17001: ("redis", "command", 65),
    18001: ("tcpbanner", "connection", 45),
    18002: ("tcpbanner", "keepalive_connection", 45),
    18003: ("tcpbanner", "keepalive_secret", 60),
    18004: ("tcpbanner", "keepalive_data", 50),
    18005: ("tcpbanner", "data", 50),
    19001: ("llmnr", "query_response", 75),  # an answer to a decoy query: poisoning attempt
    20001: ("mongodb", "login_attempt", 70),
    **{99000 + i: ("user", f"module_{i}", 50) for i in range(10)},
}
SIGN_OF_LIFE = frozenset({1000, 1001, 1002, 1004, 1005, 1006})  # boot, messages, pings
UNKNOWN_SEVERITY = 50
HONEYCRED_SEVERITY = 95  # a configured decoy credential was used

SECRET_KEYS = frozenset({"PASSWORD", "PASS", "PASSWD", "SECRET", "TOKEN", "HASH", "NTLMHASH"})
USERNAME_KEYS = ("USERNAME", "USER")
MAX_LOGDATA_KEYS = 16
MAX_VALUE_CHARS = 200


class Record(BaseModel):
    model_config = ConfigDict(extra="ignore")
    logtype: int
    logdata: dict[str, Any] | str = Field(default_factory=dict)
    node_id: str | None = Field(default=None, max_length=255)
    src_host: str | None = Field(default=None, max_length=255)
    dst_port: int | None = None
    utc_time: str | None = Field(default=None, max_length=40)
    local_time: str | None = Field(default=None, max_length=40)
    honeycred: bool | None = None


def _time(record: Record) -> datetime:
    for value in (record.utc_time, record.local_time):  # both are UTC in sanitizeLog
        if value:
            try:
                return datetime.strptime(value, "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=UTC)
            except ValueError:
                continue
    return datetime.now(UTC)


def _clean(value: Any) -> str:
    return redact_ips(str(value))[:MAX_VALUE_CHARS]


def is_sign_of_life(record: Record) -> bool:
    return record.logtype in SIGN_OF_LIFE


def to_event(record: Record) -> EventIn:
    logdata = record.logdata if isinstance(record.logdata, dict) else {"msg": record.logdata}
    known = LOGTYPES.get(record.logtype)
    if known is None:
        category, type_, severity = "honeypot", "opencanary.unknown", UNKNOWN_SEVERITY
    else:
        service, action, severity = known
        category = "system" if service == "base" else "honeypot"
        type_ = f"opencanary.{service}.{action}"

    personal: dict[str, str] = {}
    for key in USERNAME_KEYS:
        value = logdata.get(key)
        if isinstance(value, str) and value:
            personal["username"] = value[:256]
            break
    kept = {
        str(k)[:40]: _clean(v)
        for k, v in sorted(logdata.items())
        if str(k).upper() not in SECRET_KEYS and str(k).upper() not in USERNAME_KEYS
    }
    attributes: dict[str, Any] = {
        "logtype": record.logtype,
        "logdata": dict(list(kept.items())[:MAX_LOGDATA_KEYS]),
    }
    if record.dst_port is not None and record.dst_port >= 0:
        attributes["dst_port"] = record.dst_port
    if record.honeycred:
        attributes["honeycred"] = True
        attributes["decoy_credential"] = True  # the engine's normalized name (ADR 0022)
        severity = HONEYCRED_SEVERITY

    return EventIn(
        category=category,
        type=type_,
        observed_at=_time(record),
        severity=severity,
        actor=record.src_host or None,
        target=_clean(record.node_id) if record.node_id else None,
        attributes=attributes,
        personal=personal,
    )
