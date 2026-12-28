# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The live display's map projection (ADR 0041): Equal Earth, in the map's own units.

``scripts/world_map.py`` draws the countries with this function into
``web/static/world.svg``; the summary places markers and arcs with the same one, so the
page draws them without a projection of its own.
"""

from __future__ import annotations

import math

A1, A2, A3, A4 = 1.340264, -0.081106, 0.000893, 0.003796
M = math.sqrt(3) / 2
WIDTH = 1000.0
_X_MAX = 2 * math.sqrt(3) * math.pi / (3 * A1)  # at the equator, 180 degrees east
_THETA_POLE = math.asin(M)
_Y_MAX = _THETA_POLE * (A4 * _THETA_POLE**8 + A3 * _THETA_POLE**6 + A2 * _THETA_POLE**2 + A1)
SCALE = WIDTH / 2 / _X_MAX
HEIGHT = round(2 * _Y_MAX * SCALE, 1)
VIEWBOX = f"0 0 {WIDTH:g} {HEIGHT:g}"


def project(lat: float, lon: float) -> tuple[float, float]:
    """(x, y) in the SVG's viewBox: x grows eastwards, y southwards."""
    lat = max(-90.0, min(90.0, lat))
    lon = max(-180.0, min(180.0, lon))
    theta = math.asin(M * math.sin(math.radians(lat)))
    t2 = theta * theta
    t6 = t2 * t2 * t2
    x = (
        2
        * math.sqrt(3)
        * math.radians(lon)
        * math.cos(theta)
        / (3 * (9 * A4 * t6 * t2 + 7 * A3 * t6 + 3 * A2 * t2 + A1))
    )
    y = theta * (A4 * t6 * t2 + A3 * t6 + A2 * t2 + A1)
    return round(WIDTH / 2 + x * SCALE, 1), round(HEIGHT / 2 - y * SCALE, 1)


# What the live display shows: from 75 degrees north (above Greenland's coasts and
# Svalbard's south) down to 58 degrees south (Cape Horn). The empty polar bands are left
# out, so the land gets the height; points beyond them sit on the edge (``shown``).
CROP_NORTH = 75.0
CROP_SOUTH = -58.0
_CROP_TOP = project(CROP_NORTH, 0)[1]
_CROP_BOTTOM = project(CROP_SOUTH, 0)[1]
CROP_VIEWBOX = f"0 {_CROP_TOP:g} {WIDTH:g} {round(_CROP_BOTTOM - _CROP_TOP, 1):g}"


def shown(lat: float, lon: float) -> tuple[float, float]:
    """Like ``project``, with the latitude kept inside the display's crop."""
    return project(max(CROP_SOUTH, min(CROP_NORTH, lat)), lon)
