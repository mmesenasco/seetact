"""Which build is running: version and commit in the status strip and the API."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from teufelsberg import __version__, build
from teufelsberg.app import create_app
from teufelsberg.config import Settings

from .conftest import login

SHA = "0123456789abcdef0123456789abcdef01234567"


@pytest.fixture
def commit(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    build.commit.cache_clear()
    monkeypatch.setenv("TB_BUILD_COMMIT", SHA)
    yield
    build.commit.cache_clear()


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (SHA, SHA),
        (SHA.upper(), SHA),
        ("abc1234", "abc1234"),
        ("", None),
        ("main", None),
        ("12345", None),
        ("<script>", None),
    ],
)
def test_only_a_commit_hash_is_accepted(
    monkeypatch: pytest.MonkeyPatch, value: str, expected: str | None
) -> None:
    build.commit.cache_clear()
    monkeypatch.setenv("TB_BUILD_COMMIT", value)
    try:
        assert build.commit() == expected
    finally:
        build.commit.cache_clear()


def test_status_and_strip_show_the_build(
    commit: None, make_settings: Callable[..., Settings]
) -> None:
    with TestClient(create_app(make_settings()), client=("198.51.100.5", 1)) as c:
        login(c)
        status = c.get("/api/v1/status").json()
        assert status["version"] == __version__
        assert status["commit"] == SHA
        assert f"(build {SHA[:7]})" in c.get("/").text


def test_without_a_commit_the_strip_shows_the_version_only(
    monkeypatch: pytest.MonkeyPatch, make_settings: Callable[..., Settings]
) -> None:
    build.commit.cache_clear()
    monkeypatch.delenv("TB_BUILD_COMMIT", raising=False)
    with TestClient(create_app(make_settings()), client=("198.51.100.5", 1)) as c:
        login(c)
        assert c.get("/api/v1/status").json()["commit"] is None
        page = c.get("/").text
        assert f"seetact v{__version__} reads" in page
        assert "(build" not in page


def test_the_image_and_ci_pass_the_commit() -> None:
    root = Path(__file__).resolve().parents[1]
    assert "ARG TB_BUILD_COMMIT" in (root / "Dockerfile").read_text()
    assert "TB_BUILD_COMMIT=${{ github.sha }}" in (root / ".github/workflows/ci.yml").read_text()
