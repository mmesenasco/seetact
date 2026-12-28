"""The basic elements of the UI review of December 2026 (docs/design/ui-ia.md, "Palette",
"Type" and "Shapes"): cool greys with wider steps, three levels of text, one meaning per
colour, one style for section titles, labels that never wrap, page titles without a box,
and a side menu that folds to its icons."""

from __future__ import annotations

import re
from pathlib import Path

from starlette.testclient import TestClient

from .conftest import login

STATIC = Path(__file__).parents[1] / "src" / "teufelsberg" / "web" / "static"
CSS = (STATIC / "app.css").read_text()
ROOT_END = CSS.index("}", CSS.index(":root"))
ROOT, RULES = CSS[:ROOT_END], CSS[ROOT_END:]


def _decls(selector: str) -> str:
    """The declarations of every rule whose selector list names ``selector``."""
    found = []
    plain = re.sub(r"/\*.*?\*/", "", RULES, flags=re.S)
    for sel, body in re.findall(r"([^{}]+)\{([^{}]*)\}", plain):
        if selector in [s.strip() for s in sel.split(",")]:
            found.append(body)
    assert found, selector
    return ";".join(found)


def test_the_palette_is_in_tokens() -> None:
    tokens = {
        "--bg": "#101316",
        "--surface": "#1b1f24",
        "--raised": "#262b32",
        "--line": "#353c45",
        "--field-line": "#646d78",
        "--field-bg": "#0c0f12",
        "--text": "#e6e8eb",
        "--text-2": "#b4bac1",
        "--muted": "#8b949e",
        "--l1-text": "#9aa4b1",
    }
    for name, value in tokens.items():
        assert re.search(rf"{name}:\s*{value};", ROOT), name
    for name in ("--attention:", "--error:", "--on-link:", "--link-wash:"):
        assert name in ROOT, name


def test_no_colour_outside_the_tokens() -> None:
    """A colour that means something is a token in :root (`docs/development.md`), so a change of
    palette is one edit."""
    assert re.findall(r"#[0-9a-fA-F]{3,8}\b", RULES) == []


def test_amber_and_red_only_ask_for_action_or_report_an_error() -> None:
    """Waiting rules and severities are normal states: they use no warning colour."""
    for selector in (
        ".rule-waiting",
        ".rule-wait",
        ".rule-waiting .src-state",
        ".tag-sev-high",
        ".tag-sev-medium",
        ".tag-sev-critical",
        ".rows .sev-high",
        ".rows .sev-critical",
        ".src-ok .src-status",
        ".lamp-ok",
    ):
        body = _decls(selector)
        for colour in ("--l3", "--l4", "--l5", "--link)"):
            assert colour not in body, (selector, colour)
    assert "var(--attention)" in _decls(".pill.outcome-open")


def test_one_style_for_section_titles() -> None:
    for selector in (".panel > h2", ".group-title", ".opt-group legend", ".src-group > h2"):
        body = _decls(selector)
        assert "font-size: var(--fs-section)" in body, selector
        assert "color: var(--muted)" not in body, selector


def test_every_size_is_on_the_scale() -> None:
    """Title, section, text, help, meta: a size written by hand makes pages look unlike each
    other. ``em`` is allowed for monospace alone, which looks larger than the text around it."""
    sizes = set(re.findall(r"font-size:\s*([^;}]+)", RULES))
    sizes |= {s.split("/")[0] for s in re.findall(r"font:\s*([^;}]+)", RULES)}
    scale = {f"var(--fs-{n})" for n in ("title", "section", "text", "help", "meta", "code")}
    assert sizes - scale <= {"inherit", ".9em"}
    assert re.findall(r"([^{}]+)\{[^}]*font-size: \.9em", RULES)[0].strip().endswith(".data")


def test_a_detail_page_title_is_like_the_others() -> None:
    assert "font-size: var(--fs-title)" in _decls(".event-head h1")
    assert "border: 0" in _decls(".panel.event-head")


def test_the_main_action_of_a_form_is_at_its_foot() -> None:
    templates = STATIC.parent / "templates"
    for path in templates.glob("*.html"):
        assert '<div><button class="primary"' not in path.read_text(), path.name


def test_the_info_button_is_large_enough_to_press() -> None:
    body = _decls(".info-btn")
    assert "min-width: 24px" in body
    assert "min-height: 24px" in body


def test_help_text_is_readable() -> None:
    body = _decls(".hint")
    assert "font-size: var(--fs-help)" in body
    assert "color: var(--text-2)" in body


def test_counts_times_and_labels_never_wrap() -> None:
    """In a list row only the title wraps; what sits beside it keeps one line."""
    for selector in (
        ".pill",
        ".tag",
        ".chip",
        ".chip .count",
        ".rows .when",
        ".rows .sev",
        ".src-status",
        ".nowrap",
    ):
        assert "white-space: nowrap" in _decls(selector), selector


def test_the_page_title_has_no_box() -> None:
    body = _decls(".panel:has(> .page-title:first-child)")
    assert "background: none" in body
    assert "border: 0" in body
    assert "font-size: var(--fs-title)" in _decls(".page-title")


def test_three_kinds_of_button() -> None:
    assert "background: var(--link)" in _decls("button.primary")
    secondary = _decls("button.quiet")
    assert "background: none" in secondary
    assert "var(--button-line)" in secondary
    assert "background: none" in _decls(".link-button")


def test_the_side_menu_folds_to_its_icons(client: TestClient) -> None:
    login(client)
    page = client.get("/").text
    head = page.split("</head>", 1)[0]
    assert re.search(r'<script src="/static/sidebar\.js\?v=[0-9a-f]+"></script>', head)
    button = re.search(r'<button[^>]*id="sidebar-fold"[^>]*>', page)
    assert button
    assert "hidden" in button.group(0)  # shown by the script: no script, no dead button
    assert 'aria-controls="sidebar"' in button.group(0)
    assert '<span class="brand-name">seetact</span>' in page
    assert 'class="nav-settings-link"' in page  # the gear stays a way into Settings
    folded = _decls('html[data-sidebar="folded"] .shell')
    assert "grid-template-columns" in folded


def test_the_menu_script_stays_small_and_safe() -> None:
    js = (STATIC / "sidebar.js").read_text()
    assert "localStorage" in js
    assert js.count("try") >= 2  # storage can throw: reading and writing are guarded
    assert "innerHTML" not in js
    assert "eval" not in js


def test_ways_to_choose_are_cards_not_filter_chips(client: TestClient) -> None:
    """Kinds of channel and providers are actions, so they do not look like filters."""
    login(client)
    for path, names in (
        ("/settings/notifications", ("Webhook", "Microsoft Teams", "Slack", "Email")),
        ("/settings/ai", ("Mistral AI", "Another provider")),
    ):
        page = client.get(path).text
        section = page.split('id="new"', 1)[1].split("</section>", 1)[0]
        assert 'class="chip"' not in section, path
        cards = re.findall(r'<a class="choice-card"[^>]*>.*?</a>', section, re.S)
        assert len(cards) >= len(names), path
        for name in names:
            assert any(f"<b>{name}</b>" in c for c in cards), (path, name)
        for card in cards:
            assert re.search(r"<b>[^<]+</b><span>[^<]+</span>", card), card  # a line under each
