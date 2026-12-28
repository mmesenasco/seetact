"""Translation readiness (docs/design/ui-ia.md): no unmarked user-facing text in templates."""

from __future__ import annotations

import re
from pathlib import Path

from teufelsberg.web.templating import TEMPLATES

TEMPLATE_DIR = Path(TEMPLATES.env.loader.searchpath[0])  # type: ignore[union-attr]
# Text between tags that contains letters, outside Jinja expressions and statements.
TEXT_NODE = re.compile(r">([^<>{}]*[A-Za-z][^<>{}]*)<")
ALLOWED = {"seetact"}  # the product name, not translated


def _strip_jinja(html: str) -> str:
    html = re.sub(r"{%\s*trans.*?endtrans\s*%}", "", html, flags=re.S)
    html = re.sub(r"{%.*?%}", "", html, flags=re.S)
    return re.sub(r"{{.*?}}", "", html, flags=re.S)


def test_templates_have_no_unmarked_text() -> None:
    offenders = []
    for path in sorted(TEMPLATE_DIR.glob("*.html")):
        for match in TEXT_NODE.finditer(_strip_jinja(path.read_text(encoding="utf-8"))):
            text = match.group(1).strip()
            if text and text not in ALLOWED and not text.startswith("—"):
                offenders.append(f"{path.name}: {text!r}")
    assert offenders == []


def test_i18n_extension_is_active() -> None:
    rendered = TEMPLATES.env.from_string(
        '{{ _("Hello") }} {% trans n=2 %}{{ n }} items{% endtrans %}'
    )
    assert rendered.render() == "Hello 2 items"
