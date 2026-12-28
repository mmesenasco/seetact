# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The organisation on a site's reports: a name and a logo, if the site's admin wants
them (v0.5).

The logo is a PNG or a JPEG, recognised by its first bytes and its header, at most
``LOGO_MAX_BYTES`` and ``LOGO_MAX_SIDE`` pixels a side; SVG is refused, since it can
carry script. It is stored in the database, so a backup holds it, and served only to
people who read the site, with headers that keep a browser from reading it as anything
else. Reports show it only when *Show on reports* is on; seetact then stays as a small
"Prepared with seetact" line. The audit records which fields changed and the logo's
SHA-256 and size, never the file.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from teufelsberg.db.models import SiteBranding
from teufelsberg.evidence import chain
from teufelsberg.i18n import _

if TYPE_CHECKING:
    from teufelsberg.runtime import Runtime

NAME_MAX = 120
LOGO_MAX_BYTES = 200_000
LOGO_MAX_SIDE = 1024
PNG = b"\x89PNG\r\n\x1a\n"
# JPEG markers that start a frame and carry its size (not DHT, JPG or DAC)
SOF = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}


class BrandingError(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status, self.detail = status, detail


@dataclass(frozen=True)
class Image:
    type: str  # image/png | image/jpeg
    width: int
    height: int


def _png(data: bytes) -> Image | None:
    if len(data) < 24 or not data.startswith(PNG) or data[12:16] != b"IHDR":
        return None
    width, height = struct.unpack(">II", data[16:24])
    return Image("image/png", width, height)


def _jpeg(data: bytes) -> Image | None:
    if not data.startswith(b"\xff\xd8\xff"):
        return None
    i = 2
    for _segment in range(500):  # bounded: a header never has that many segments
        while i < len(data) and data[i] == 0xFF:
            i += 1  # fill bytes before a marker
        if i >= len(data):
            return None
        marker = data[i]
        i += 1
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            continue  # no length
        if marker in (0xD9, 0xDA):
            return None  # end of image or scan before a frame header
        if i + 2 > len(data):
            return None
        (length,) = struct.unpack(">H", data[i : i + 2])
        if length < 2:
            return None
        if marker in SOF:
            if i + 7 > len(data):
                return None
            height, width = struct.unpack(">HH", data[i + 3 : i + 7])
            return Image("image/jpeg", width, height)
        i += length
    return None


def image_of(data: bytes) -> Image:
    """The logo's type and size, or a ``BrandingError`` that says what is wrong."""
    if not data:
        raise BrandingError(422, _("The logo file is empty."))
    if len(data) > LOGO_MAX_BYTES:
        raise BrandingError(
            413,
            _("The logo is larger than {size} KB: save it smaller.").format(
                size=LOGO_MAX_BYTES // 1000
            ),
        )
    found = _png(data) or _jpeg(data)
    if found is None:
        raise BrandingError(422, _("The logo must be a PNG or a JPEG image."))
    if not (0 < found.width <= LOGO_MAX_SIDE and 0 < found.height <= LOGO_MAX_SIDE):
        raise BrandingError(
            422,
            _("The logo is at most {side} pixels a side: resize it.").format(side=LOGO_MAX_SIDE),
        )
    return found


def clean_name(text: str) -> str:
    name = " ".join(text.split())
    if len(name) > NAME_MAX:
        raise BrandingError(
            422, _("The organisation's name is at most {n} characters.").format(n=NAME_MAX)
        )
    return name


async def load(runtime: Runtime, site_id: str) -> SiteBranding | None:
    async with runtime.sessionmaker() as s:
        return await s.get(SiteBranding, site_id)


def view(row: SiteBranding | None, site: str) -> dict[str, Any]:
    """What a page or the API shows: never the file's bytes."""
    if row is None:
        return {"organisation": "", "show_on_reports": False, "logo": None, "revision": 0}
    logo = None
    if row.logo is not None:
        logo = {
            "type": row.logo_type,
            "width": row.logo_width,
            "height": row.logo_height,
            "bytes": len(row.logo),
            "sha256": row.logo_sha256,
            "url": logo_url(site, row.logo_sha256),
        }
    return {
        "organisation": row.organisation,
        "show_on_reports": row.show_on_reports,
        "logo": logo,
        "revision": row.revision,
    }


def logo_url(site: str, sha256: str | None) -> str:
    # the hash in the query changes the address with the file, so a cached copy is not reused
    from urllib.parse import quote

    return f"/api/v1/sites/{quote(site, safe='')}/branding/logo?v={(sha256 or '')[:12]}"


async def for_report(runtime: Runtime, site: str) -> dict[str, Any] | None:
    """The organisation for a report's header: only when *Show on reports* is on and
    there is a name or a logo."""
    site_id = runtime.site_ids.get(site)
    if site_id is None:
        return None
    row = await load(runtime, site_id)
    if row is None or not row.show_on_reports or not (row.organisation or row.logo):
        return None
    shown = view(row, site)
    return {
        "organisation": shown["organisation"],
        "logo_url": shown["logo"]["url"] if shown["logo"] else None,
    }


async def save(
    runtime: Runtime,
    site: str,
    *,
    organisation: str,
    show_on_reports: bool,
    revision: int,
    user_id: str,
    logo: bytes | None = None,
    remove_logo: bool = False,
) -> SiteBranding:
    """Store the branding; 409 when ``revision`` is not the one last read. A new logo
    replaces the old one; ``remove_logo`` drops it."""
    site_id = runtime.site_ids[site]
    name = clean_name(organisation)
    image = image_of(logo) if logo is not None else None
    now = datetime.now(UTC)
    async with chain.chain_lock(site_id), runtime.sessionmaker.begin() as s:
        row = await s.get(SiteBranding, site_id)
        current = row.revision if row is not None else 0
        if revision != current:
            raise BrandingError(
                409, _("The organisation was changed meanwhile; reload and try again.")
            )
        if row is None:
            row = SiteBranding(site_id=site_id, revision=0, updated_at=now, updated_by=user_id)
            s.add(row)
        changed: list[str] = []
        if name != (row.organisation or ""):
            row.organisation = name
            changed.append("organisation")
        if show_on_reports != bool(row.show_on_reports):
            row.show_on_reports = show_on_reports
            changed.append("show_on_reports")
        details: dict[str, Any] = {}
        if logo is not None and image is not None:
            digest = hashlib.sha256(logo).hexdigest()
            if digest != row.logo_sha256:
                row.logo, row.logo_type, row.logo_sha256 = logo, image.type, digest
                row.logo_width, row.logo_height = image.width, image.height
                changed.append("logo")
                details = {"logo_sha256": digest, "logo_bytes": len(logo), "logo_type": image.type}
        elif remove_logo and row.logo is not None:
            row.logo = row.logo_type = row.logo_sha256 = None
            row.logo_width = row.logo_height = None
            changed.append("logo")
            details = {"logo_removed": True}
        if not changed:
            return row
        row.revision = current + 1
        row.updated_at, row.updated_by = now, user_id
        await s.flush()
        await runtime.writer.append_audit_in(
            s,
            chain_id=site_id,
            site_id=site_id,
            actor_type="user",
            actor_id=user_id,
            action="setting.branding_changed",
            subject=f"site:{site}",
            details={"revision": row.revision, "fields": changed, **details},
        )
    return row
