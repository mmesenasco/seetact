"""The organisation on a site's reports (v0.5): a name and a logo, off until the site's
admin turns them on.

The logo is a PNG or JPEG recognised by its header, size-capped, never SVG; it is served
only to people who read the site, with headers that keep a browser from reading it as
anything else; the audit records its hash and size, never the file. Reports show the
organisation only when asked, with seetact as a small line.
"""

from __future__ import annotations

import base64
import struct
import zlib
from collections.abc import Iterator
from typing import Any

import pytest
from starlette.testclient import TestClient

from teufelsberg import branding
from teufelsberg.app import create_app
from teufelsberg.db.models import AuditEntry

from .conftest import csrf_header, login
from .test_actions import _rows
from .test_case_report import _case
from .test_roles import as_, person

ORG = "Example Ltd"


def png(width: int = 40, height: int = 20) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(kind + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    rows = b"".join(b"\x00" + b"\xff\xff\xff" * width for _ in range(height))
    return (
        branding.PNG
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(rows))
        + chunk(b"IEND", b"")
    )


def jpeg(width: int = 64, height: int = 32) -> bytes:
    app0 = b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    sof = b"\xff\xc0" + struct.pack(">HBHHB", 11, 8, height, width, 1) + b"\x01\x11\x00"
    return b"\xff\xd8" + app0 + sof + b"\xff\xd9"


SVG = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'


@pytest.fixture
def c(ingest_settings: Any) -> Iterator[TestClient]:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as client:
        login(client)
        client.headers.update(csrf_header(client))
        yield client


def _put(c: TestClient, **body: Any) -> Any:
    rev = c.get("/api/v1/sites/default/branding").json()["revision"]
    return c.put("/api/v1/sites/default/branding", json={"revision": rev, **body})


# --- the logo ----------------------------------------------------------------------------------


def test_png_and_jpeg_are_read_from_their_header() -> None:
    assert branding.image_of(png(40, 20)) == branding.Image("image/png", 40, 20)
    assert branding.image_of(jpeg(64, 32)) == branding.Image("image/jpeg", 64, 32)


@pytest.mark.parametrize(
    ("data", "status"),
    [
        (SVG, 422),
        (b"", 422),
        (b"GIF89a" + b"\x00" * 20, 422),
        (b"\xff\xd8\xff\xe0\x00", 422),  # a JPEG cut before its frame header
        (png(2000, 10), 422),
        (b"\x89PNG\r\n\x1a\n" + b"\x00" * (branding.LOGO_MAX_BYTES + 1), 413),
    ],
)
def test_anything_else_is_refused(data: bytes, status: int) -> None:
    with pytest.raises(branding.BrandingError) as caught:
        branding.image_of(data)
    assert caught.value.status == status


def test_the_api_stores_and_serves_the_logo_behind_login(c: TestClient) -> None:
    logo = png()
    r = _put(
        c, organisation=f"  {ORG} ", show_on_reports=True, logo=base64.b64encode(logo).decode()
    )
    assert r.status_code == 200, r.text
    shown = r.json()
    assert shown["organisation"] == ORG
    assert shown["logo"]["type"] == "image/png"
    assert (shown["logo"]["width"], shown["logo"]["bytes"]) == (40, len(logo))
    assert "data" not in shown["logo"]
    r = c.get(shown["logo"]["url"])
    assert r.status_code == 200
    assert r.content == logo
    assert r.headers["content-type"] == "image/png"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "sandbox" in r.headers["content-security-policy"]
    (entry,) = _rows(c, AuditEntry, AuditEntry.action == "setting.branding_changed")
    assert entry.details["fields"] == ["organisation", "show_on_reports", "logo"]
    assert entry.details["logo_bytes"] == len(logo)
    assert ORG not in str(entry.details)
    c.cookies.clear()
    assert c.get(shown["logo"]["url"]).status_code == 401


def test_svg_is_refused_and_a_stale_revision_conflicts(c: TestClient) -> None:
    r = _put(c, logo=base64.b64encode(SVG).decode())
    assert r.status_code == 422
    assert "PNG or a JPEG" in r.json()["detail"]
    assert _put(c, logo="not base64!").status_code == 422
    assert _put(c, organisation=ORG).status_code == 200
    stale = c.put("/api/v1/sites/default/branding", json={"revision": 0, "organisation": "X"})
    assert stale.status_code == 409


def test_removing_the_logo_and_who_may_change_it(c: TestClient) -> None:
    _put(c, logo=base64.b64encode(jpeg()).decode())
    url = c.get("/api/v1/sites/default/branding").json()["logo"]["url"]
    r = _put(c, remove_logo=True)
    assert r.json()["logo"] is None
    assert c.get(url).status_code == 404
    person(c, "ana", "analyst")
    as_(c, "ana")
    assert c.get("/api/v1/sites/default/branding").status_code == 200
    assert c.put("/api/v1/sites/default/branding", json={"revision": 2}).status_code == 403


# --- on the reports ----------------------------------------------------------------------------


def test_reports_show_the_organisation_only_when_asked(c: TestClient) -> None:
    case = _case(c)
    _put(c, organisation=ORG, logo=base64.b64encode(png()).decode())
    page = c.get(f"/cases/{case['id']}/report/print").text
    assert ORG not in page
    assert "Prepared with seetact" not in page
    _put(c, organisation=ORG, show_on_reports=True)
    page = c.get(f"/cases/{case['id']}/report/print").text
    assert ORG in page
    assert 'class="org-logo" src="/api/v1/sites/default/branding/logo?v=' in page
    assert "Prepared with seetact" in page
    md = c.get(f"/cases/{case['id']}/report.md").text
    assert md.startswith(f"**{ORG}**")
    period = c.get("/reports/default").text
    assert ORG in period
    assert "Prepared with seetact" in period


def test_the_settings_page_takes_an_upload(c: TestClient) -> None:
    page = c.get("/settings/site?site=default").text
    assert "Organisation on reports" in page
    rev = c.get("/api/v1/sites/default/branding").json()["revision"]
    form = {"site": "default", "revision": str(rev), "organisation": ORG}
    r = c.post(
        "/settings/site/branding",
        data={**form, "show_on_reports": "on"},
        files={"logo": ("logo.png", png(), "image/png")},
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    shown = c.get("/api/v1/sites/default/branding").json()
    assert (shown["organisation"], shown["show_on_reports"]) == (ORG, True)
    r = c.post(
        "/settings/site/branding",
        data={**form, "revision": str(shown["revision"])},
        files={"logo": ("logo.svg", SVG, "image/svg+xml")},
    )
    assert r.status_code == 422
    assert "The logo must be a PNG or a JPEG image." in r.text
