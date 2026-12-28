# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""CPE names for the inventory (ADR 0051): read the 2.3 formatted string and the 2.2 URI.

A product's CPE names a part, a vendor and a product, without a version: the product's
version stays in its own field. Written seetact's own way because the known libraries
are LGPL. Only what matching needs is read: part, vendor, product and, in an NVD match
criterion, the version.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote

PARTS = frozenset({"a", "o", "h"})
ANY = frozenset({"*", "-", ""})
MAX_CPE = 300
# a component: letters, digits and the punctuation CPE allows, with backslash escapes
_COMPONENT = re.compile(r"^(?:[a-z0-9._\-~!\"#$%&'()+,/;<=>@\[\]^`{|}]|\\.)+$")


class CpeError(ValueError):
    pass


@dataclass(frozen=True)
class Cpe:
    part: str
    vendor: str
    product: str
    version: str = "*"

    @property
    def key(self) -> str:
        """``part:vendor:product``, how a product's CPE is compared."""
        return f"{self.part}:{self.vendor}:{self.product}"

    def formatted(self) -> str:
        """The 2.3 formatted string, with the version and the rest as ANY."""
        return f"cpe:2.3:{self.key}:{self.version}:*:*:*:*:*:*:*"

    def short(self) -> str:
        """``cpe:2.3:part:vendor:product``, as NVD's ``virtualMatchString`` takes it."""
        return f"cpe:2.3:{self.key}"


def _split23(text: str) -> list[str]:
    parts, current, escaped = [], [], False
    for ch in text:
        if escaped:
            current.append("\\" + ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == ":":
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)
    if escaped:
        raise CpeError("a CPE cannot end with a backslash")
    parts.append("".join(current))
    return parts


def parse(text: str) -> Cpe:
    """A CPE from ``cpe:2.3:part:vendor:product[:version...]`` or ``cpe:/part:vendor:product``."""
    value = text.strip().lower()
    if not value or len(value) > MAX_CPE:
        raise CpeError("a CPE of at most 300 characters")
    if value.startswith("cpe:2.3:"):
        fields = _split23(value[len("cpe:2.3:") :])
    elif value.startswith("cpe:/"):
        fields = [unquote(f) for f in value[len("cpe:/") :].split(":")]
    else:
        raise CpeError("a CPE starts with cpe:2.3: or cpe:/")
    if len(fields) < 3:
        raise CpeError("a CPE names at least a part, a vendor and a product")
    part, vendor, product = fields[0], fields[1], fields[2]
    version = fields[3] if len(fields) > 3 and fields[3] else "*"
    if part not in PARTS:
        raise CpeError("the part of a CPE is a, o or h")
    for name, component in (("vendor", vendor), ("product", product)):
        if component in ANY or not _COMPONENT.match(component):
            raise CpeError(f"the {name} of a CPE is missing or has characters CPE does not allow")
    return Cpe(part, vendor, product, version)


def product_cpe(text: str) -> Cpe:
    """A product's CPE: no version, which goes in the product's own field."""
    cpe = parse(text)
    if cpe.version not in ANY:
        raise CpeError("a product's CPE has no version: write the version in its own field")
    return Cpe(cpe.part, cpe.vendor, cpe.product)
