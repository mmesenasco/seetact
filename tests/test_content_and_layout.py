"""Words and layout from a review of 0.5.0 in use: pages that agree with each other, one
spelling, labels a person reads, and a layout that keeps credits and lines whole."""

from __future__ import annotations

from pathlib import Path

from starlette.testclient import TestClient

from teufelsberg.feeds.ioc import IocFeed
from teufelsberg.web.display import _texts

from .conftest import login

STATIC = Path(__file__).parents[1] / "src/teufelsberg/web/static"
TEMPLATES = Path(__file__).parents[1] / "src/teufelsberg/web/templates"


def test_a_public_indicator_feed_is_not_called_your_own() -> None:
    assert IocFeed.title == "Indicator feed"


def test_one_spelling_on_the_retention_page(client: TestClient) -> None:
    login(client)
    page = client.get("/settings/retention").text
    assert "Your organisation decides" in page
    assert "Pseudonymisation" in page
    assert "Normalised events" in page
    for us in ("organization", "Pseudonymization", "Normalized"):
        assert us not in page


def test_neighbouring_addresses_say_plainly_how_they_count() -> None:
    macros = (TEMPLATES / "macros.html").read_text()
    assert "shown together; each still counts on its own." in macros
    assert "counted as before" not in macros


def test_the_live_feed_starts_every_line_with_the_address() -> None:
    words = _texts()
    assert words["feed_from"] == "{actor} ({country})"
    assert words["feed_from_no_country"] == "{actor}"


def test_the_certificate_check_is_a_command_on_its_own_line() -> None:
    box = (TEMPLATES / "_tls_box.html").read_text()
    assert (
        '<pre class="data command">{{ "openssl x509 -noout -ext subjectAltName -in seetact.crt" }}'
        in box
    )


def test_layout_keeps_lines_and_credits_whole() -> None:
    app = (STATIC / "app.css").read_text()
    assert "scrollbar-gutter: stable;" in app
    assert ".sidebar-nav { flex: 1; min-height: 0; overflow-y: auto; }" in app
    display = (STATIC / "display.css").read_text()
    assert "min-width: 11.5rem; flex: 1 1 0;" in display
    search = (TEMPLATES / "source_new.html").read_text()
    assert "placeholder=\"{{ _('Search, e.g. fortigate') }}\"" in search
