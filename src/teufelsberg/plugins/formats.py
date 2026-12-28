# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Message body formats offered to plugins (ADR 0014): CEF, LEEF, key=value, JSON.

Tolerant readers for attacker-controlled text: they never evaluate anything,
cap the number of fields, and raise PayloadError (with a snake_case code) when
the text is not in the expected format.
"""

from __future__ import annotations

import json
import re
from typing import Any

from teufelsberg.plugins.api import PayloadError

MAX_FIELDS = 200
_KV = re.compile(r'([A-Za-z_][A-Za-z0-9_.-]{0,63})=("(?:[^"\\]|\\.)*"|\S*)')
_CEF_EXT_KEY = re.compile(r"(?:^| )([A-Za-z0-9_.\[\]-]{1,63})=")


def _unescape_cef_header(text: str) -> str:
    return text.replace("\\|", "|").replace("\\\\", "\\")


def _split_cef_header(text: str, parts: int) -> list[str] | None:
    """Split on unescaped pipes into ``parts`` fields plus the rest."""
    out: list[str] = []
    cur: list[str] = []
    i = 0
    while i < len(text) and len(out) < parts:
        ch = text[i]
        if ch == "\\" and i + 1 < len(text):
            cur.append(text[i : i + 2])
            i += 2
            continue
        if ch == "|":
            out.append(_unescape_cef_header("".join(cur)))
            cur = []
        else:
            cur.append(ch)
        i += 1
    if len(out) < parts:
        return None
    out.append(text[i:])
    return out


def parse_cef(text: str) -> dict[str, Any]:
    start = text.find("CEF:")
    if start < 0:
        raise PayloadError("not a CEF message", code="not_cef")
    parts = _split_cef_header(text[start + 4 :], 7)
    if parts is None:
        raise PayloadError("incomplete CEF header", code="bad_cef")
    keys = (
        "cef_version",
        "vendor",
        "product",
        "device_version",
        "signature_id",
        "name",
        "severity",
    )
    fields: dict[str, Any] = dict(zip(keys, parts[:7], strict=True))
    ext = parts[7]
    matches = list(_CEF_EXT_KEY.finditer(ext))
    for n, m in enumerate(matches[:MAX_FIELDS]):
        end = matches[n + 1].start() if n + 1 < len(matches) else len(ext)
        value = ext[m.end() : end].strip()
        value = (
            value.replace("\\=", "=").replace("\\n", " ").replace("\\r", " ").replace("\\\\", "\\")
        )
        fields.setdefault(m.group(1), value)
    return fields


def parse_leef(text: str) -> dict[str, Any]:
    start = text.find("LEEF:")
    if start < 0:
        raise PayloadError("not a LEEF message", code="not_leef")
    head = text[start + 5 :].split("|", 5)
    if len(head) < 6:
        raise PayloadError("incomplete LEEF header", code="bad_leef")
    version, vendor, product, dev_version, event_id, rest = head
    delimiter = "\t"
    if version.startswith("2") and "|" in rest:
        delim, rest = rest.split("|", 1)
        if delim.startswith("x") or delim.startswith("0x"):
            try:
                delimiter = chr(int(delim.removeprefix("0x").removeprefix("x"), 16))
            except ValueError:
                delimiter = "\t"
        elif len(delim) == 1:
            delimiter = delim
    fields: dict[str, Any] = {
        "leef_version": version,
        "vendor": vendor,
        "product": product,
        "device_version": dev_version,
        "event_id": event_id,
    }
    for pair in rest.split(delimiter)[:MAX_FIELDS]:
        key, sep, value = pair.partition("=")
        if sep and key.strip():
            fields.setdefault(key.strip()[:63], value)
    return fields


def parse_kv(text: str) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    for m in list(_KV.finditer(text))[:MAX_FIELDS]:
        value = m.group(2)
        if value.startswith('"') and value.endswith('"') and len(value) >= 2:
            value = value[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        fields.setdefault(m.group(1), value)
    if not fields:
        raise PayloadError("no key=value pairs", code="not_kv")
    return fields


def parse_json(text: str) -> dict[str, Any]:
    start = text.find("{")
    try:
        data = json.loads(text[start:]) if start >= 0 else None
    except ValueError:
        data = None
    if not isinstance(data, dict):
        raise PayloadError("not a JSON object", code="not_json")
    return data


PARSERS = {"cef": parse_cef, "leef": parse_leef, "json": parse_json, "kv": parse_kv}
