# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""What the pages say: triggers and event fields in words, no internal name, dark controls."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml
from starlette.testclient import TestClient

from teufelsberg.engine.reasons import describe, trigger_reason
from teufelsberg.web.views import attribute_is_empty, attribute_label

from .test_pages import _raise_to_4, client  # noqa: F401

SRC = Path(__file__).parents[1] / "src/teufelsberg"


def test_every_default_trigger_has_words() -> None:
    doc = yaml.safe_load((SRC / "engine/default.yaml").read_text())
    for trigger in doc["triggers"]:
        assert trigger["id"] not in trigger_reason(trigger["id"]), trigger["id"]


def test_a_custom_trigger_is_named_not_guessed() -> None:
    text = describe("level.rise.trigger", {"from": 1, "to": 3, "triggers": ["mine.x"]})
    assert text == "The level rose from 1 to 3 because the trigger mine.x fired."


def test_a_rise_without_trigger_ids_is_still_a_sentence() -> None:
    text = describe("level.rise.trigger", {"from": 1, "to": 3})
    assert text == "The level rose from 1 to 3 because a direct trigger fired."


@pytest.mark.parametrize(
    ("key", "label"),
    [
        ("dst_port", "Port"),
        ("username_pseudonym", "Account (pseudonym)"),
        ("never_seen", "never_seen"),
        ("never_seen_pseudonym", "never_seen (pseudonym)"),
    ],
)
def test_attribute_labels(key: str, label: str) -> None:
    assert attribute_label(key) == label


def test_false_and_zero_are_answers_not_empty() -> None:
    assert [v for v in (None, "", [], {}, False, 0, "x") if not attribute_is_empty(v)] == [
        False,
        0,
        "x",
    ]


def test_the_event_page_names_its_fields_and_drops_empty_ones(
    client: TestClient,  # noqa: F811
) -> None:
    _raise_to_4(client)
    found = re.search(r'href="(/events/[0-9A-Za-z-]+)"', client.get("/events?view=all").text)
    assert found
    page = client.get(found.group(1)).text
    assert '<dt title="dst_port">Port</dt>' in page
    assert ">{}<" not in page
    assert "someone touched a decoy" in page
    assert "deception.interaction" in page  # the id stays, for who writes rules


def test_setup_instructions_do_not_show_the_internal_name() -> None:
    for path in SRC.rglob("*.py"):
        assert not re.search(r"<teufelsberg[a-z-]*>", path.read_text()), path


def test_browser_controls_are_dark() -> None:
    assert re.search(r":root \{[^}]*color-scheme: dark;", (SRC / "web/static/app.css").read_text())
