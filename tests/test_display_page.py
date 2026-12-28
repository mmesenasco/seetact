"""The live display page (ADR 0041): map file, projection, and what the page carries."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from teufelsberg import mapproj
from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.display_data import centroids
from teufelsberg.web.glossary import entry as glossary_entry

from .conftest import csrf_header, login

STATIC = Path(__file__).resolve().parent.parent / "src/teufelsberg/web/static"


# --- map file and projection -----------------------------------------------------------


def test_the_world_map_has_every_country_coded() -> None:
    svg = (STATIC / "world.svg").read_text(encoding="utf-8")
    assert f'viewBox="{mapproj.VIEWBOX}"' in svg
    codes = re.findall(r'data-c="([A-Z]{2}|)"', svg)
    assert len(codes) >= 170
    coded = {c for c in codes if c}
    assert {"NL", "CN", "RU", "US", "BR", "IT", "DE"} <= coded
    assert "AQ" not in coded
    assert coded <= set(centroids())  # every shaded country can also be marked
    assert "<script" not in svg


def test_projection_fits_the_map() -> None:
    w, h = mapproj.WIDTH, mapproj.HEIGHT
    assert mapproj.project(0, 0) == pytest.approx((w / 2, h / 2), abs=0.1)
    assert mapproj.project(0, 180)[0] == pytest.approx(w, abs=0.1)
    assert mapproj.project(0, -180)[0] == pytest.approx(0, abs=0.1)
    assert mapproj.project(90, 0)[1] == pytest.approx(0, abs=0.1)
    assert mapproj.project(-90, 0)[1] == pytest.approx(h, abs=0.1)
    x, y = mapproj.project(52.37, 4.89)  # Amsterdam: north of the middle, a little east
    assert w / 2 < x < w / 2 + 20
    assert y < h / 2
    assert mapproj.project(95, 200) == mapproj.project(90, 180)  # clamped


def test_the_crop_leaves_out_both_polar_bands() -> None:
    x, y, w, h = (float(v) for v in mapproj.CROP_VIEWBOX.split())
    assert (x, w) == (0, mapproj.WIDTH)
    assert y == pytest.approx(mapproj.project(mapproj.CROP_NORTH, 0)[1], abs=0.1)
    assert y + h == pytest.approx(mapproj.project(mapproj.CROP_SOUTH, 0)[1], abs=0.1)
    assert y > 0
    assert y + h < mapproj.HEIGHT


def test_points_beyond_the_crop_stay_on_its_edge() -> None:
    top = mapproj.project(mapproj.CROP_NORTH, 0)[1]
    bottom = mapproj.project(mapproj.CROP_SOUTH, 0)[1]
    assert mapproj.shown(78.2, 15.6)[1] == pytest.approx(top, abs=0.1)  # Svalbard
    assert mapproj.shown(-77.8, 166.7)[1] == pytest.approx(bottom, abs=0.1)  # Antarctica
    assert mapproj.shown(52.37, 4.89) == mapproj.project(52.37, 4.89)  # inside: unchanged


def test_the_map_box_has_the_crops_proportions() -> None:
    """The map cell takes the map's shape, so no empty bands appear beside it."""
    _, _, w, h = mapproj.CROP_VIEWBOX.split()
    css = (STATIC / "display.css").read_text(encoding="utf-8")
    assert f"aspect-ratio: {w} / {h};" in css


# --- the page --------------------------------------------------------------------------


@pytest.fixture
def client(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    settings = make_settings(sites=[{"name": "default", "country": "IT"}])
    with TestClient(create_app(settings)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def test_the_page_carries_every_panel_and_no_inline_code(client: TestClient) -> None:
    r = client.get("/display")
    assert r.status_code == 200
    page = r.text
    for part in (
        'id="live"',
        'id="map"',
        'id="feed"',
        'id="tactics"',
        'id="timeline"',
        'id="spark"',
        'id="rhythm"',
        'id="targets"',
        'id="ports"',
        'id="sources"',
        'id="stale"',
        'id="kpi-inside"',  # the three questions, in this order (ADR 0076)
        'id="kpi-inside-note"',  # no sign is not proof: said in plain sight
        'id="kpi-look"',
        'id="kpi-knocking"',
        'id="new-sources"',
        'id="level"',
        'src="/static/display.js?v=',
        'href="/static/display.css?v=',
        'href="https://db-ip.com"',
        "Natural Earth",
        'data-site="default"',
        'data-map="/static/world.svg?v=',
    ):
        assert part in page, part
    # CSP default-src 'self': no inline script or style may run
    assert not re.search(r"<script(?![^>]*\b(src=|type=\"application/json\"))", page)
    assert "<style" not in page
    assert " style=" not in page
    assert 'aria-label="Back to seetact"' in page  # a signed-in user can leave


def test_the_feed_has_the_right_column_and_the_map_the_left(client: TestClient) -> None:
    page = client.get("/display").text
    assert f'data-viewbox="{mapproj.CROP_VIEWBOX}"' in page
    left = page.index('class="live-left"')
    right = page.index('class="live-side"')
    # the map is the background layer; its title and legend lead the left column
    assert (
        page.index('id="map"')
        < left
        < page.index('class="tile map-card"')
        < page.index('id="tactics"')
        < right
    )
    assert right < page.index('id="feed"') < page.index('id="targets"')


def test_the_display_says_the_kill_chain_is_not_watched_in_a_few_words(
    client: TestClient,
) -> None:
    """The full explanation sits behind the (i) and on the sources page, where something
    can be done about it; the wall keeps a short line so the rhythm never reads as the
    kill chain being calm."""
    page = client.get("/display").text
    head = page[page.index('id="rhythm-head"') :].split("</h2>", 1)[0]
    assert 'class="info"' in head
    assert 'id="rhythm-unwatched"' in head
    _term, text = glossary_entry("attack-rhythm")
    assert "ATT&CK" in text
    assert "rhythm_note" not in page


def test_the_rhythm_has_a_scale(client: TestClient) -> None:
    page = client.get("/display").text
    assert 'id="rhythm-scale"' in page


def _texts(client: TestClient) -> dict[str, Any]:
    page = client.get("/display").text
    blob = page[page.index('<script type="application/json" id="i18n">') :]
    return dict(json.loads(blob[blob.index(">") + 1 : blob.index("</script>")]))


def test_the_texts_the_script_shows_are_translatable(client: TestClient) -> None:
    page = client.get("/display").text
    blob = page[page.index('<script type="application/json" id="i18n">') :]
    texts = json.loads(blob[blob.index(">") + 1 : blob.index("</script>")])
    for key in (
        "stale",
        "no_map",
        "tactics",
        "today",
        "rhythm_scale",
        "rhythm_more",
        "rhythm_highest",
        "source_age",
        "peak",
        "band_level",
        "band_unknown",
        "rhythm_cell",
        "weekdays",
        "tactic_unwatched",
        "repeated",
        "seen_long",
        "inside_unwatched",
        "feed_line",
        "level",
    ):
        assert key in texts, key
    assert len(texts["tactics"]) == 14


def test_the_inset_has_no_caption_and_the_map_names_the_site(client: TestClient) -> None:
    """The enlarged inset explains itself; its caption overlapped the
    country labels. The site's name stays for screen readers."""
    texts = _texts(client)
    assert "inset" not in texts
    js = client.get("/static/display.js").text
    assert "inset-cap" not in js
    assert "inset-cap" not in client.get("/static/display.css").text
    page = client.get("/display").text
    assert "Around" not in page
    assert re.search(r'id="map"[^>]*aria-label="[^"]*default', page)


def test_the_rhythm_reads_in_words_and_resists_one_busy_hour(client: TestClient) -> None:
    """Legible cells, a legend in words, a scale one odd hour cannot
    flatten, and a redraw when the tile changes size."""
    texts = _texts(client)
    assert texts["rhythm_more"] == "more"  # no "up to N an hour"
    assert texts["rhythm_highest"] == "highest: {n}"  # short: the count of the busiest hour
    assert "{day}" in texts["rhythm_highest_at"]  # when, on hover
    js = client.get("/static/display.js").text
    assert "ResizeObserver" in js
    assert "percentile" in js  # the darkest shade from the 95th percentile of the week
    assert re.search(r"Math\.max\(11,", js)  # labels never under 11 px


def test_the_static_files_are_served(client: TestClient) -> None:
    for name, kind in (("display.js", "javascript"), ("display.css", "css"), ("world.svg", "svg")):
        r = client.get(f"/static/{name}")
        assert r.status_code == 200, name
        assert kind in r.headers["content-type"], name
    js = client.get("/static/display.js").text
    assert "innerHTML" not in js.replace("/* innerHTML: never */", "")  # data as text only
    assert "eval(" not in js


def test_live_is_in_the_sidebar(client: TestClient) -> None:
    page = client.get("/").text
    nav = page[page.index('<nav class="sidebar-nav"') :]
    assert 'href="/display"' in nav[: nav.index("</nav>")]


def test_the_summary_places_points_on_the_map(client: TestClient) -> None:
    site = client.get("/api/v1/display/summary").json()["map"]["site"]
    assert site["x"] is not None
    assert (site["x"], site["y"]) == mapproj.project(site["lat"], site["lon"])


def test_the_header_shows_the_sites_name(client: TestClient) -> None:
    rev = client.get("/api/v1/sites/default/profile").json()["revision"]
    client.put(
        "/api/v1/sites/default/profile",
        json={"display_name": "Sede <di> Genova", "revision": rev},
    ).raise_for_status()
    page = client.get("/display").text
    assert '<span id="site-label">Sede &lt;di&gt; Genova</span>' in page
    assert client.get("/display/data/summary").json()["site_label"] == "Sede <di> Genova"
    js = client.get("/static/display.js").text
    assert "site_label" in js  # kept current by the page as well


def test_the_live_page_keeps_the_top_for_the_figures(client: TestClient) -> None:
    page = client.get("/display").text
    head, _, rest = page.partition('<div id="live"')
    assert '<div class="mode">' not in head  # no observe-only strip above the header
    foot = rest[rest.index('<footer class="live-foot">') :]
    assert "Observe-only" in foot
    assert 'href="https://db-ip.com"' in foot  # credits in the footer, not in the legend
    start = rest.index('<div class="legend">')
    legend = rest[start : rest.index("</section>", start)]
    assert "db-ip.com" not in legend
    header = rest[: rest.index("</header>")]
    assert 'id="stale"' in header  # the stale notice lives in the header: no empty grid row


def test_the_timeline_needs_no_colour_legend(client: TestClient) -> None:
    page = client.get("/display").text
    assert "Events and level, 24 hours" in page
    assert "Amber" not in page
    assert "Teal: events per hour" not in page


def test_attackers_are_coloured_on_the_map_alone(client: TestClient) -> None:
    """UI review, December 2026: red for an address a list names, yellow for one no list
    names, light red when there is no list to ask; the rest of the display stays grey."""
    page = client.get("/display").text
    start = page.index('<div class="legend">')
    legend = page[start : page.index("</section>", start)]
    for word in ("listed", "not listed", "to look at", "to a command server"):
        assert f">{word}<" in legend or f">{word}" in legend
    assert 'class="lg-nolists" hidden' in legend  # the no-list line shows only without a list
    assert "Activity by hour, 7 days" in page
    assert "Attack rhythm" not in page
    app_css = (STATIC / "app.css").read_text(encoding="utf-8")
    root = app_css[app_css.index(":root") : app_css.index("}", app_css.index(":root"))]
    for token in ("--map-listed", "--map-unlisted", "--map-suspect", "--map-site"):
        assert token in root
    css = (STATIC / "display.css").read_text(encoding="utf-8")
    map_rules = [ln for ln in css.splitlines() if "--map-" in ln]
    assert map_rules
    assert all(".world" in ln or ".lg-" in ln for ln in map_rules)
    assert "76, 201, 186" not in css  # no teal left on the live display
    js = (STATIC / "display.js").read_text(encoding="utf-8")
    assert "lg-nolists" in js
    assert "m.lists" in js


def test_the_map_is_the_background_and_zooms_to_where_the_events_are(client: TestClient) -> None:
    """UI review, December 2026: the map fills the page behind the tiles instead of a
    box of its own, and its zoom keeps only the part of the world with events in the
    free area between the tiles."""
    page = client.get("/display").text
    live = page[page.index('<div id="live"') :]
    # the map is a layer of the page, not a tile inside the left column
    assert live.index('id="map"') < live.index('class="live-left"')
    left = live[live.index('class="live-left"') : live.index('class="live-side"')]
    assert 'id="map-focus"' in left  # the free area the zoom aims at
    assert left.index('class="tile map-card"') < left.index('id="map-focus"')
    assert '<div class="legend">' in left  # title and legend stay together, over the map
    js = (STATIC / "display.js").read_text(encoding="utf-8")
    assert "function fitMap" in js
    assert '$("map-focus")' in js
    css = (STATIC / "display.css").read_text(encoding="utf-8")
    assert ".map-layer" in css


def test_the_polar_picture_names_its_own_reading(client: TestClient) -> None:
    page = client.get("/display?picture=polar").text
    assert 'data-picture="polar"' in page
    assert "Where attacks come from" in page
    assert "rings at 2,000 and 6,000 km" in page
    assert "Polar picture of the countries" in page
    assert '<div class="legend">' in page  # the same marks as the map
    js = (STATIC / "display.js").read_text(encoding="utf-8")
    assert "function renderPolar" in js
    texts = json.loads(page.split('id="i18n">', 1)[1].split("</script>", 1)[0])
    assert {"polar_km", "polar_farther", "polar_north", "polar_no_site"} <= texts.keys()


def test_the_footer_fits_and_keeps_the_credits(client: TestClient) -> None:
    """At 1920 pixels the long observe-only sentence pushed the
    DB-IP credit, which its licence requires, out of the footer."""
    page = client.get("/display").text
    foot = page[page.index('<footer class="live-foot">') :]
    foot = foot[: foot.index("</footer>")]
    who = foot[foot.index('class="who"') :]
    assert "reads your tools and changes nothing on them" in who  # in the title
    shown = re.sub(r'title="[^"]*"', "", who)
    assert "changes nothing" not in shown  # the full sentence only on hover
    assert "Observe-only" in shown
    assert 'href="https://db-ip.com"' in shown
    credit = shown.index("db-ip.com")
    assert credit < 400  # near the start: never the part an ellipsis cuts
