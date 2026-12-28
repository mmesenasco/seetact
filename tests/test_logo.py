"""The mark (A1-p, compact): no blip any more; the upper central sector, between the arms
of the V, takes the alert level's colour. Missing data hatches it, never the calm grey."""

from __future__ import annotations

import re
from pathlib import Path

from starlette.testclient import TestClient

from .conftest import login

CSS = Path(__file__).resolve().parent.parent / "src/teufelsberg/web/static/app.css"


def test_the_mark_colours_the_upper_sector_and_has_no_blip(client: TestClient) -> None:
    login(client)
    page = client.get("/").text
    marks = re.findall(r"<svg viewBox=\"13 5 38 38\".*?</svg>", page, flags=re.S)
    assert marks, "the mark is on the page"
    for svg in marks:
        assert "radome-blip" not in svg
        assert "<circle" not in svg
        # the sector: from the centre up the V's left arm, the arc, back down the right arm
        assert 'class="radome-sector" d="M32 24L24 10.1A16 16 0 0 1 40 10.1Z"' in svg
        # drawn first, so the lines stay on top of the colour
        assert svg.index("radome-sector") < svg.index("radome-line")


def test_the_sector_takes_the_level_and_unknown_hatches_it() -> None:
    css = CSS.read_text(encoding="utf-8")
    assert ".radome-sector { fill: var(--level); }" in css
    unknown = re.search(r"body\.conf-unknown \.radome-sector[^{]*\{([^}]*)\}", css)
    assert unknown
    assert "url(#radome-hatch)" in unknown.group(1)
    assert "radome-blip" not in css
