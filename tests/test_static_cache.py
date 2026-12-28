"""Static files carry a content hash, so a browser never mixes a new page with an old
stylesheet (seen on a phone after the rc5 upgrade: the sidebar drawn without its CSS)."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.web import templating

from .conftest import csrf_header, login


@pytest.fixture
def client(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(make_settings())) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def test_every_static_link_is_versioned_by_content(client: TestClient) -> None:
    pages = [client.get(u).text for u in ("/", "/display", "/settings/site")]
    pages.append(client.get("/login").text)
    refs = set()
    for page in pages:
        refs |= set(re.findall(r'(?:href|src|data-map)="(/static/[^"]+)"', page))
    assert {r.split("?")[0] for r in refs} >= {
        "/static/app.css",
        "/static/htmx.min.js",
        "/static/display.css",
        "/static/display.js",
        "/static/world.svg",
    }
    for ref in refs:
        path, _, query = ref.partition("?")
        assert re.fullmatch(r"v=[0-9a-f]{12}", query), ref
        assert query == "v=" + templating.asset_hash(path.removeprefix("/static/"))


def test_the_hash_follows_the_content(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(templating, "STATIC_DIR", tmp_path)
    templating.asset_hash.cache_clear()
    (tmp_path / "a.css").write_text("body{}", encoding="utf-8")
    first = templating.static_url("a.css")
    templating.asset_hash.cache_clear()
    (tmp_path / "a.css").write_text("body{color:red}", encoding="utf-8")
    assert templating.static_url("a.css") != first
    assert templating.static_url("missing.css") == "/static/missing.css"
    templating.asset_hash.cache_clear()


def test_versioned_files_are_cached_and_the_rest_revalidated(client: TestClient) -> None:
    url = templating.static_url("app.css")
    cached = client.get(url)
    assert cached.status_code == 200
    assert cached.headers["cache-control"] == "public, max-age=31536000, immutable"
    plain = client.get("/static/app.css")
    assert plain.headers["cache-control"] == "no-cache"
    stale = client.get("/static/app.css?v=000000000000")  # an old page's link
    assert stale.headers["cache-control"] == "no-cache"
