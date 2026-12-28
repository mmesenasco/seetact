"""Response guides (ADR 0043): the shipped library, validation, overrides, and which guide
applies (rule, then category, then level; missing data has its own)."""

from __future__ import annotations

from pathlib import Path

import pytest

from teufelsberg.engine.correlation.rules import load_rules
from teufelsberg.guides import (
    CONDITION_LABELS,
    MAX_CONDITIONAL,
    MAX_STEPS,
    Conditional,
    Guide,
    all_texts,
    base_steps,
    event_facts,
    guide_view,
    load_guides,
)
from teufelsberg.settings_store import CONTACT_ROLES

GOOD = """\
id: guide.local_scan
applies_to:
  category: network
title: Our own network check
summary: Our weekly check from the NAS.
first: [Confirm the NAS ran its check.]
contain: [Nothing to do if it did.]
escalate:
  when: [The NAS did not run a check.]
  call: [internal_it]
"""


def test_every_shipped_rule_has_a_guide() -> None:
    library = load_guides()
    missing = [r.id for r in load_rules(None) if library.for_rule(r.id) is None]
    assert missing == []


def test_the_library_covers_categories_levels_and_missing_data() -> None:
    library = load_guides()
    for category in ("authentication", "network", "malware", "vulnerability", "honeypot", "system"):
        assert library.pick(category=category) is not None, category
    for level in (2, 3, 4, 5):
        assert library.pick(level=level) is not None, level
    assert library.pick(level=1) is None  # calm: no guide
    assert library.missing_data() is not None
    assert library.problems == []


def test_every_shipped_guide_follows_the_rules_of_the_adr() -> None:
    for guide in load_guides().guides.values():
        assert guide.shipped
        for part in (guide.first, guide.contain, guide.escalate.when):
            assert 1 <= len(base_steps(part)) <= MAX_STEPS, guide.id
            assert len(part) - len(base_steps(part)) <= MAX_CONDITIONAL, guide.id
        assert set(guide.escalate.call) <= set(CONTACT_ROLES)
        parts = [*all_texts(guide.first), *all_texts(guide.contain)]
        text = " ".join([guide.title, guide.summary, *parts]).lower()
        assert "compliant" not in text, guide.id
        assert "compliance" not in text, guide.id
        assert "teufelsberg" not in text, guide.id
        assert not guide.title.endswith("."), guide.id


def test_the_most_specific_guide_wins() -> None:
    library = load_guides()
    rule = library.pick(rule="corr.detection_then_c2", category="malware", level=4)
    assert rule is not None
    assert rule.applies_to.rule == "corr.detection_then_c2"
    category = library.pick(rule="corr.unknown", category="honeypot", level=4)
    assert category is not None
    assert category.applies_to.category == "honeypot"
    level = library.pick(level=4)
    assert level is not None
    assert level.applies_to.level == 4
    assert library.pick(level=1) is None  # a calm level carries no guide
    assert library.pick() is None


def test_an_installation_replaces_a_guide_by_id_and_adds_its_own(tmp_path: Path) -> None:
    (tmp_path / "local.yaml").write_text(GOOD, encoding="utf-8")
    replaced = GOOD.replace("guide.local_scan", "guide.category.honeypot").replace(
        "category: network", "category: honeypot"
    )
    (tmp_path / "honeypot.yaml").write_text(replaced, encoding="utf-8")
    library = load_guides(tmp_path)
    assert library.problems == []
    honeypot = library.pick(category="honeypot")
    assert honeypot is not None
    assert honeypot.title == "Our own network check"
    assert not honeypot.shipped
    assert "guide.local_scan" in library.guides


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (("first: [Confirm the NAS ran its check.]", "first: []"), "first"),
        (("first: [Confirm the NAS ran its check.]", f"first: [{', '.join(['x'] * 7)}]"), "first"),
        (("Nothing to do if it did.", "x" * 301), "contain"),
        (("call: [internal_it]", "call: [neighbour]"), "call"),
        (("category: network", "category: network\n  level: 4"), "exactly one"),
        (("id: guide.local_scan", "id: local_scan"), "id"),
        (("summary: Our weekly check from the NAS.", "summary: x\nshipped: true"), "not a guide"),
        (("call: [internal_it]", "call: [internal_it]\nlinks: [http://example.com]"), "https"),
        (("[Nothing to do if it did.]", "[{if: actor_far_away, text: x}, y]"), "contain"),
        (("[Nothing to do if it did.]", "[{if: actor_inside, text: x, also: y}, y]"), "contain"),
        (("[Nothing to do if it did.]", "[{if: actor_inside, text: x}]"), "without a condition"),
        (
            ("[Nothing to do if it did.]", "[y" + ", {if: asset_ot, text: x}" * 5 + "]"),
            "with a condition",
        ),
        (("category: network", "level: 1"), "level"),
    ],
)
def test_a_bad_file_is_reported_and_skipped(
    tmp_path: Path, change: tuple[str, str], message: str
) -> None:
    old, new = change
    (tmp_path / "bad.yaml").write_text(GOOD.replace(old, new), encoding="utf-8")
    library = load_guides(tmp_path)
    assert len(library.problems) == 1
    assert library.problems[0].startswith("bad.yaml")
    assert message in library.problems[0]
    assert "guide.local_scan" not in library.guides
    assert library.pick(category="honeypot") is not None  # the shipped ones stay


def test_the_view_shows_the_site_contacts_for_each_role() -> None:
    guide = load_guides().for_rule("corr.detection_then_c2")
    assert guide is not None
    contacts = [
        {"role": "msp", "name": "Example MSP desk", "phone": "+39 0131 000 002", "email": ""},
        {"role": "legal", "name": "Studio Esempio", "phone": "", "email": "x@example.com"},
    ]
    view = guide_view(guide, contacts)
    roles = {r["role"]: r for r in view["roles"]}
    assert [c["name"] for c in roles["msp"]["contacts"]] == ["Example MSP desk"]
    assert roles["internal_it"]["contacts"] == []  # the role stays, with nobody set
    assert "legal" not in roles  # not a role this guide calls


def test_no_guide_points_to_a_rule_that_does_not_exist() -> None:
    rules = {r.id for r in load_rules(None)}
    dangling = [
        g.id
        for g in load_guides().guides.values()
        if g.applies_to.rule is not None and g.applies_to.rule not in rules
    ]
    assert dangling == []


def test_the_library_flags_guides_for_unknown_rules(tmp_path: Path) -> None:
    (tmp_path / "old.yaml").write_text(
        GOOD.replace("category: network", "rule: corr.renamed_long_ago"), encoding="utf-8"
    )
    library = load_guides(tmp_path)
    assert library.dangling({r.id for r in load_rules(None)}) == ["guide.local_scan"]


# --- conditional steps and the level-2 guide (ADR 0043, points 9 and 10) ----------------

CONDITIONAL = GOOD.replace(
    "contain: [Nothing to do if it did.]",
    """contain:
- Nothing to do if it did.
- if: actor_outside
  text: Block the address on the firewall.
- Tell the NAS owner.
- if: asset_ot
  text: Leave the production line running.""",
).replace(
    "  when: [The NAS did not run a check.]",
    """  when:
  - The NAS did not run a check.
  - if: decoy_credential
    text: Always.""",
)


def _guide(tmp_path: Path, text: str = CONDITIONAL) -> Guide:
    (tmp_path / "local.yaml").write_text(text, encoding="utf-8")
    library = load_guides(tmp_path)
    assert library.problems == []
    return library.guides["guide.local_scan"]


def test_a_guide_without_facts_shows_its_base_steps_and_labels_the_others(
    tmp_path: Path,
) -> None:
    guide = _guide(tmp_path)
    plain = _guide(
        tmp_path,
        GOOD.replace(
            "[Nothing to do if it did.]", "[Nothing to do if it did., Tell the NAS owner.]"
        ),
    )
    view = guide_view(guide, [])
    assert view["contain"] == guide_view(plain, [])["contain"]
    assert view["contain"] == ["Nothing to do if it did.", "Tell the NAS owner."]
    assert view["contain_if"] == [
        {
            "condition": "actor_outside",
            "label": CONDITION_LABELS["actor_outside"],
            "text": "Block the address on the firewall.",
        },
        {
            "condition": "asset_ot",
            "label": CONDITION_LABELS["asset_ot"],
            "text": "Leave the production line running.",
        },
    ]
    assert [s["condition"] for s in view["when_if"]] == ["decoy_credential"]
    assert view["first_if"] == []


def test_an_event_with_no_facts_reads_like_the_base_guide(tmp_path: Path) -> None:
    view = guide_view(_guide(tmp_path), [], frozenset())
    assert view["contain"] == ["Nothing to do if it did.", "Tell the NAS owner."]
    assert view["when"] == ["The NAS did not run a check."]
    assert view["contain_if"] == view["when_if"] == []  # nothing labelled on an event


@pytest.mark.parametrize(
    ("fact", "contain", "when"),
    [
        (
            "actor_outside",
            [
                "Nothing to do if it did.",
                "Block the address on the firewall.",
                "Tell the NAS owner.",
            ],
            ["The NAS did not run a check."],
        ),
        (
            "asset_ot",
            [
                "Nothing to do if it did.",
                "Tell the NAS owner.",
                "Leave the production line running.",
            ],
            ["The NAS did not run a check."],
        ),
        (
            "decoy_credential",
            ["Nothing to do if it did.", "Tell the NAS owner."],
            ["The NAS did not run a check.", "Always."],
        ),
        ("actor_inside", ["Nothing to do if it did.", "Tell the NAS owner."], None),
        ("asset_exposed", ["Nothing to do if it did.", "Tell the NAS owner."], None),
    ],
)
def test_each_fact_adds_only_its_own_steps_in_place(
    tmp_path: Path, fact: str, contain: list[str], when: list[str] | None
) -> None:
    view = guide_view(_guide(tmp_path), [], frozenset({fact}))
    assert view["first"] == ["Confirm the NAS ran its check."]
    assert view["contain"] == contain
    assert view["when"] == (when or ["The NAS did not run a check."])


def test_a_level_or_missing_data_guide_has_no_conditions(tmp_path: Path) -> None:
    for applies in ("level: 4", "data: missing"):
        (tmp_path / "bad.yaml").write_text(
            CONDITIONAL.replace("category: network", applies), encoding="utf-8"
        )
        library = load_guides(tmp_path)
        assert library.problems, applies
        assert "only rule and category guides" in library.problems[0]


@pytest.mark.parametrize(
    ("fields", "facts"),
    [
        ({}, set()),
        ({"actor": "198.51.100.7"}, {"actor_outside"}),
        ({"actor": "192.0.2.10", "actor_internal": True}, {"actor_inside"}),
        ({"attributes": {"decoy_credential": True}}, {"decoy_credential"}),
        ({"attributes": {"decoy_credential": "yes"}}, set()),  # booleans only
        ({"zone": "ot"}, {"asset_ot"}),
        ({"zone": "unknown"}, set()),
        ({"exposed": True}, {"asset_exposed"}),
    ],
)
def test_facts_come_from_normalized_fields_only(fields: dict[str, object], facts: set[str]) -> None:
    args: dict[str, object] = {
        "attributes": {},
        "actor": None,
        "actor_internal": False,
        "zone": None,
        "exposed": False,
        **fields,
    }
    assert event_facts(**args) == facts


def test_every_condition_has_a_label() -> None:
    assert set(CONDITION_LABELS) == set(Conditional.model_fields["condition"].annotation.__args__)


def test_shipped_guides_use_conditions_only_to_add_steps() -> None:
    """Every shipped conditional step sits in a rule or category guide, and each part keeps
    base steps that stand without any fact."""
    used = set()
    for guide in load_guides().guides.values():
        for part in (guide.first, guide.contain, guide.escalate.when):
            used |= {v.condition for v in part if isinstance(v, Conditional)}
            assert base_steps(part), guide.id
    assert used == set(CONDITION_LABELS)  # each condition serves at least one guide
