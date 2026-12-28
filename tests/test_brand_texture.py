"""The touches made in the public demo live in the product: the
brand texture in the top bars and the AI triage's own colour."""

from __future__ import annotations

import re
from pathlib import Path

from starlette.testclient import TestClient

STATIC = Path(__file__).parents[1] / "src" / "teufelsberg" / "web" / "static"


def test_the_texture_is_plain_lines() -> None:
    svg = (STATIC / "trama-e-bar.svg").read_text()
    assert set(re.findall(r"<\s*([a-zA-Z0-9:_-]+)", svg)) == {"svg", "g", "line"}
    assert "script" not in svg.lower()
    assert "href" not in svg.lower()
    assert len(svg) < 20_000  # cleaned: no provenance blob, no lines out of view


def test_the_bars_carry_the_texture_unless_more_contrast_is_asked(client: TestClient) -> None:
    for css in ("app.css", "display.css"):
        text = client.get(f"/static/{css}").text
        assert 'url("trama-e-bar.svg")' in text, css
        assert "prefers-contrast: more" in text, css
    r = client.get("/static/trama-e-bar.svg")
    assert r.status_code == 200
    assert "svg" in r.headers["content-type"]


def test_the_ai_has_its_own_colour_as_tokens() -> None:
    css = (STATIC / "app.css").read_text()
    for token in ("--ai:", "--ai-text:", "--ai-line:"):
        assert token in css, token
    rules = css[css.index("/* AI triage (ADR 0047)") :]
    assert "#a78bfa" not in rules  # the rules use the tokens, not hex values
    assert "border-left: 3px solid var(--ai)" in rules
