# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Build ``src/teufelsberg/data/country_centroids.json`` from Natural Earth.

Input: ``ne_50m_admin_0_countries.geojson`` (public domain) from
https://github.com/nvkelso/natural-earth-vector (``geojson/``). Output: for each ISO
3166-1 alpha-2 code, the English name and the label point Natural Earth places inside
the country, which the live display uses to mark a country (ADR 0041).

    python scripts/country_centroids.py ne_50m_admin_0_countries.geojson
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "src/teufelsberg/data/country_centroids.json"


def main(path: str) -> int:
    features = json.loads(Path(path).read_text(encoding="utf-8"))["features"]
    out: dict[str, list[object]] = {}
    for f in features:
        p = f["properties"]
        code = str(p.get("ISO_A2_EH") or p.get("ISO_A2") or "")
        if len(code) != 2 or not code.isalpha():
            continue  # disputed areas without a code
        out[code.upper()] = [
            str(p["NAME"]),
            round(float(p["LABEL_Y"]), 2),
            round(float(p["LABEL_X"]), 2),
        ]
    OUT.write_text(json.dumps(dict(sorted(out.items())), separators=(",", ":")) + "\n", "utf-8")
    print(f"{len(out)} countries written to {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
