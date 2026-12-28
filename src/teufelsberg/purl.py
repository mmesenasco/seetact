# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Package URLs for the inventory (ADR 0051), read with packageurl-python (MIT).

A product's PURL names a package by type, namespace and name, without version or
qualifiers: the version stays in the product's own field, and qualifiers such as the
architecture do not change which package it is.
"""

from __future__ import annotations

from packageurl import PackageURL

MAX_PURL = 300


class PurlError(ValueError):
    pass


def read(text: str) -> PackageURL:
    value = text.strip()
    if not value or len(value) > MAX_PURL:
        raise PurlError("a PURL of at most 300 characters")
    try:
        purl = PackageURL.from_string(value)
    except ValueError as exc:
        raise PurlError(f"not a PURL: {str(exc)[:120]}") from None
    if not purl.type or not purl.name:
        raise PurlError("a PURL names at least a type and a name")
    return purl


def key(purl: PackageURL) -> str:
    """``pkg:type/namespace/name``: what is compared."""
    return PackageURL(type=purl.type, namespace=purl.namespace, name=purl.name).to_string()


def product_purl(text: str) -> str:
    """A product's PURL: no version; qualifiers and subpath dropped."""
    purl = read(text)
    if purl.version:
        raise PurlError("a product's PURL has no version: write the version in its own field")
    return key(purl)
