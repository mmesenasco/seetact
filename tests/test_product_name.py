"""The product is seetact; "Teufelsberg" is only the codename (README) and never appears
in what a person reads: pages, notifications, explanations, the command's own messages."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.web import glossary

from .conftest import csrf_header, login

SRC = Path(__file__).resolve().parent.parent / "src/teufelsberg"
PAGES = [
    "/",
    "/events",
    "/history",
    "/display",
    "/settings",
    "/settings/sources",
    "/settings/sources/new",
    "/settings/site",
    "/settings/displays",
    "/settings/rules",
    "/settings/inventory",
    "/settings/exceptions",
    "/settings/retention",
    "/login",
]


@pytest.fixture
def client(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(make_settings())) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _visible(html: str) -> str:
    html = re.sub(r"<script.*?</script>", "", html, flags=re.S)
    html = re.sub(r'(?:href|src|action|data-map)="[^"]*"', "", html)
    return html


@pytest.mark.parametrize("url", PAGES)
def test_no_page_names_the_codename(client: TestClient, url: str) -> None:
    page = client.get(url).text
    assert "teufelsberg" not in _visible(page).lower(), url


def test_explanations_and_translatable_text_use_the_product_name() -> None:
    for term, text in glossary.entries().values():
        assert "teufelsberg" not in (term + text).lower()
    found = []
    for path in SRC.rglob("*.py"):
        for m in re.finditer(r'_\(\s*((?:"[^"]*"\s*)+)\)', path.read_text(encoding="utf-8")):
            if "teufelsberg" in m.group(1).lower():
                found.append(f"{path.name}: {m.group(1)[:60]}")
    for path in (SRC / "web/templates").glob("*.html"):
        for m in re.finditer(r"\{%\s*trans.*?endtrans\s*%\}|_\(\"[^\"]*\"\)", path.read_text()):
            # the old variable prefix may be named, to say what to rename (ADR 0042)
            if "teufelsberg" in m.group(0).replace("TEUFELSBERG_", "").lower():
                found.append(f"{path.name}: {m.group(0)[:60]}")
    assert not found, found


def test_the_command_answers_to_seetact(capsys: pytest.CaptureFixture[str]) -> None:
    from teufelsberg.__main__ import main

    with pytest.raises(SystemExit):
        main(["--help"])
    out = capsys.readouterr().out
    assert out.startswith("usage: seetact")
    # environment variables keep their TEUFELSBERG_ prefix: existing installations set them
    assert "teufelsberg" not in out.lower()
    assert "$SEETACT_CONFIG" in out
    pyproject = (SRC.parent.parent / "pyproject.toml").read_text()
    assert 'seetact = "teufelsberg.__main__:main"' in pyproject


ROOT = SRC.parent.parent
# Wire identifiers keep the codename (ADR 0042): webhook headers and the CEF vendor field.
WIRE = re.compile(r"X-Teufelsberg-|CEF:0\|Teufelsberg\|")


def _user_docs() -> list[Path]:
    docs = ROOT / "docs"
    return [
        # the development guide is for contributors and names the codename of the code
        *(p for p in docs.glob("*.md") if p.name != "development.md"),
        *docs.glob("integrations/*.md"),
        *docs.glob("deploy/**/*.md"),
        ROOT / "config.example.yaml",
        ROOT / "THIRD-PARTY-NOTICES.md",
        *(p for p in (ROOT / "deploy").rglob("*") if p.is_file()),
        SRC / "collectors/wazuh/teufelsberg_rules.xml",
        SRC / "collectors/wazuh/custom-teufelsberg",
    ]


def test_user_docs_name_the_product() -> None:
    """Setup guides, sample config and deploy files say seetact; design records and ADRs
    keep the codename, as the README explains."""
    found = []
    for path in _user_docs():
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if "Teufelsberg" in WIRE.sub("", line):
                found.append(f"{path.relative_to(ROOT)}:{n}")
    assert found == []
