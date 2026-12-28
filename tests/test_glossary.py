"""Explanations behind a small (i) beside the main items of a page (glossary)."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

import pytest
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.web import glossary

from .conftest import csrf_header, login


@pytest.fixture
def client(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(make_settings())) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def test_every_entry_has_a_term_and_full_sentences() -> None:
    entries = glossary.entries()
    assert {
        "level",
        "confidence",
        "evidence",
        "edge-detection",
        "correlation",
        "ioc",
        "c2",
        "kev",
        "geolocation",
        "to-look-at",
        "decoy",
        "kill-chain",
        "display",
    } <= set(entries)
    for key, (term, text) in entries.items():
        assert term, key
        assert text.endswith("."), key
        assert len(text) < 400, key  # a tooltip, not an article


def test_unknown_keys_fail_loudly() -> None:
    with pytest.raises(KeyError):
        glossary.entry("no-such-term")


def _tips(page: str) -> list[tuple[str, str]]:
    return re.findall(r'aria-describedby="(tip-[\w-]+)".*?id="\1"[^>]*>([^<]+)<', page, re.S)


@pytest.mark.parametrize(
    ("url", "keys"),
    [
        ("/", {"level", "confidence"}),
        ("/display", {"geolocation", "inside", "to-look-at", "knocking", "kill-chain"}),
        ("/history", {"evidence"}),
        ("/settings/sources/new", {"edge-detection", "ioc", "decoy"}),
        ("/settings/displays", {"display", "geolocation"}),
    ],
)
def test_pages_explain_their_main_items(client: TestClient, url: str, keys: set[str]) -> None:
    page = client.get(url).text
    tips = _tips(page)
    assert tips, url
    shown = {tid.split("-", 1)[1].rsplit("-", 1)[0] for tid, _ in tips}
    assert keys <= shown, (url, shown)
    ids = [tid for tid, _ in tips]
    assert len(ids) == len(set(ids))  # every tooltip has its own id
    assert 'class="info"' in page
    assert 'role="tooltip"' in page


def test_the_button_is_reachable_and_labelled(client: TestClient) -> None:
    page = client.get("/").text
    m = re.search(r'<button type="button" class="info-btn"[^>]*>', page)
    assert m
    assert 'aria-label="About the level"' in m.group(0)
