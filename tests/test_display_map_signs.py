"""The live map's signs say what they mean: the line to a command
server is not the arc of a listed attacker, the inset keeps the countries' shades and its
labels inside, and the feed says how old every row is."""

from __future__ import annotations

import re
from pathlib import Path

STATIC = Path(__file__).resolve().parents[1] / "src" / "teufelsberg" / "web" / "static"


def _rule(css: str, selector: str) -> str:
    found = re.search(re.escape(selector) + r"\s*\{([^}]*)\}", css)
    assert found, selector
    return found.group(1)


def test_the_c2_sample_is_dashed_like_the_line_and_listed_arcs_are_thin() -> None:
    css = (STATIC / "display.css").read_text()
    assert "dashed" in _rule(css, ".lg-out")
    assert "stroke-dasharray" in _rule(css, ".world .arc-out")
    listed = _rule(css, ".world .arc-in.listed")
    out = _rule(css, ".world .arc-out")
    width = lambda rule: float(re.search(r"stroke-width:\s*([\d.]+)", rule).group(1))  # noqa: E731
    assert width(listed) < width(out) / 2  # never mistaken for the line to a C2


def test_the_inset_copies_the_shaded_countries_and_bounds_its_labels() -> None:
    js = (STATIC / "display.js").read_text()
    inset = js[js.index("function renderInset") :]
    inset = inset[: inset.index("\n  }\n")]
    assert '"use"' not in inset  # a <use> clone lost the countries' shades
    assert "cloneNode(true)" in inset
    assert "label(lens, c, r, ki, 11, taken, region)" in inset


def test_every_feed_row_says_how_old_it_is() -> None:
    js = (STATIC / "display.js").read_text()
    assert "T.age_minutes" in js
    assert "T.age_just_now" in js


def test_points_say_more_on_hover() -> None:
    """A point on the map, in the map and in the inset, tells its
    place, events, lists and kinds of attack on hover."""
    js = (STATIC / "display.js").read_text()
    hover = js[js.index("function hover(") :]
    hover = hover[: hover.index("\n  }\n")]
    assert "innerHTML" not in js  # the data stays text
    shown = js[js.index("function showTip(") :]
    assert "textContent" in shown[: shown.index("\n  }\n")]
    for key in ("hover_events", "hover_listed", "hover_types", "hover_last", "hover_look"):
        assert "T." + key in hover
    assert js.count("hover(overlay,") >= 2  # countries and arc origins on the map
    assert js.count("hover(lens,") >= 2  # and in the inset
    assert js.count("hover(world,") == 1  # and on the polar picture
    # drawn again every minute: what a person reads stays, on both pictures
    assert js.count("    refreshTip();") == 2
    assert 'id="map-tip"' in (STATIC.parent / "templates" / "display.html").read_text()
    css = (STATIC / "display.css").read_text()
    assert "pointer-events" in _rule(css, ".world .hit")


def test_the_inset_keeps_clear_of_marks_and_their_labels() -> None:
    """The United States' mark and label sat on the inset's edge;
    the corner was chosen on the points' centres only."""
    js = (STATIC / "display.js").read_text()
    place = js[js.index("function insetPlace") :]
    place = place[: place.index("\n  }\n")]
    assert "near(" in place


def test_to_look_at_is_a_triangle_on_the_map_and_in_the_legend() -> None:
    """A hollow circle for not blocked next to a filled one for
    not listed was told apart only by its fill; at wall distance a shape is needed."""
    js = (STATIC / "display.js").read_text()
    drawing = js[js.index("function attacker(") :]
    drawing = drawing[: drawing.index("\n  }\n")]
    assert '"mark-open", d:' in drawing  # a path, the triangle
    assert '"circle", { "class": "mark-open"' not in drawing
    page = (STATIC.parent / "templates" / "display.html").read_text()
    legend = page[page.index('class="lg-open"') :]
    assert legend.index("<path") < legend.index("to look at")
