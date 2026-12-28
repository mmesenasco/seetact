# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Build ``src/teufelsberg/web/static/world.svg`` from Natural Earth.

Input: ``ne_110m_admin_0_countries.geojson`` (public domain) from
https://github.com/nvkelso/natural-earth-vector (``geojson/``). Output: one path per
country in the Equal Earth projection of ``teufelsberg.mapproj``, with its ISO 3166-1
alpha-2 code in ``data-c`` so the live display can shade it (ADR 0041). Antarctica is
left out: no one attacks from there, and it takes a fifth of the height.

    python scripts/world_map.py ne_110m_admin_0_countries.geojson
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from teufelsberg.mapproj import VIEWBOX, project

OUT = Path(__file__).resolve().parent.parent / "src/teufelsberg/web/static/world.svg"


def _ring(points: list[list[float]]) -> str:
    out: list[str] = []
    last = None
    for lon, lat in points:
        x, y = project(lat, lon)
        here = f"{x:g} {y:g}"
        if here != last:
            out.append(here)
            last = here
    return "M" + "L".join(out) + "Z" if len(out) > 2 else ""


def _paths(geometry: dict[str, Any]) -> str:
    polygons = geometry["coordinates"]
    if geometry["type"] == "Polygon":
        polygons = [polygons]
    return "".join(_ring(ring) for polygon in polygons for ring in polygon)


def main(path: str) -> int:
    features = json.loads(Path(path).read_text(encoding="utf-8"))["features"]
    rows = []
    for f in sorted(features, key=lambda f: str(f["properties"].get("ISO_A2_EH"))):
        p = f["properties"]
        code = str(p.get("ISO_A2_EH") or "")
        if code == "AQ":
            continue
        code = code.upper() if len(code) == 2 and code.isalpha() else ""
        d = _paths(f["geometry"])
        if d:
            rows.append(f'<path data-c="{code}" d="{d}"/>')
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{VIEWBOX}" class="world">'
        '<g class="countries">' + "".join(rows) + "</g></svg>\n"
    )
    OUT.write_text(svg, encoding="utf-8")
    print(f"{len(rows)} countries, {len(svg) // 1024} KiB written to {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
