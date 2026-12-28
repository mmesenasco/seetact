"""One radius for controls and boxes, one for tiny marks (docs/design/ui-ia.md): a filter
chip has the same corners as the box around it."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

STATIC = Path(__file__).parents[1] / "src" / "teufelsberg" / "web" / "static"
# controls and containers; bars, cells and swatches; round dots are a shape, not a radius
ALLOWED = {"var(--radius)", "var(--radius-mark)", "50%"}


@pytest.mark.parametrize("name", ["app.css", "display.css", "report.css"])
def test_every_radius_is_a_token(name: str) -> None:
    css = (STATIC / name).read_text()
    values = re.findall(r"border-radius:\s*([^;}]+)", css)
    assert values
    assert {v.strip() for v in values} <= ALLOWED, name


@pytest.mark.parametrize("name", ["app.css", "report.css"])
def test_the_tokens_are_declared(name: str) -> None:
    """display.css comes after app.css and uses its tokens; the report stands alone."""
    root = (STATIC / name).read_text().split(":root", 1)[1].split("}", 1)[0]
    assert re.search(r"--radius:\s*4px", root)
    assert re.search(r"--radius-mark:\s*2px", root)
