# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""An event's type in words: ``suricata.web_application_attack`` reads *Web application
attack*. For people only; the type itself stays beside it, in the title and the facts."""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable

_CVE = re.compile(r"cve[-_](\d{4})[-_](\d{4,7})", re.I)
_UPPER = frozenset(
    {
        *("ai", "api", "c2", "cdn", "cve", "dhcp", "dns", "dos", "ftp", "http", "https", "ics"),
        *("id", "ids", "imap", "ioc", "ip", "ips", "lfi", "mfa", "nas", "ot", "php", "rce"),
        *("rdp", "rfi", "sip", "smb", "smtp", "sql", "sqli", "ssh", "ssl", "sso", "tcp", "tls"),
        *("udp", "uri", "url", "vm", "vnc", "vpn", "waf", "xss"),
    }
)
_WORDS = {
    "bf": "brute force",
    "bruteforce": "brute force",
    "auth": "sign-in",
    "login": "sign-in",
    "failed": "failed",
    "useragent": "user agent",
    "vuln": "vulnerability",
}


# types whose words alone would mislead
_NAMES = {
    "suricata.reputation": "Listed address",
    "suricata.reputation_contact": "Contact with a listed address",
}


# the same, when every event is a request from outside: no machine of the site has it
_REQUESTS = {
    "suricata.a_network_trojan_was_detected": "Trojan-like request",
}


def plain_type(value: object, request: bool = False) -> str:
    raw = str(value or "").strip()
    if request and raw in _REQUESTS:
        return _REQUESTS[raw]
    if raw in _NAMES:
        return _NAMES[raw]
    # the source's own prefix, and a scenario's author, name the tool: it is said beside
    name = raw.rpartition("/")[2] if "/" in raw else raw.partition(".")[2] or raw
    cves = _CVE.findall(name)
    words = [w for w in re.split(r"[\s._:-]+", _CVE.sub(" ", name)) if w]
    out = [_WORDS.get(w.lower(), w.upper() if w.lower() in _UPPER else w) for w in words]
    out += [f"CVE-{year}-{number}" for year, number in cves]
    text = " ".join(out)
    return text[:1].upper() + text[1:] if text else raw


def plain_types(values: Iterable[object], requests: Collection[str] = ()) -> list[str]:
    """Each once: two tools may call the same thing by one name. ``requests``: the types
    whose events are all requests from outside (``reach.only_requests``)."""
    return list(dict.fromkeys(plain_type(v, v in requests) for v in values if v))
