"""The fixed message of a retry (ADR 0047): what was wrong, never the refused answer."""

from __future__ import annotations

import pytest

from teufelsberg.ai.retry import allowed_line, correction, listed


def test_only_references_are_listed_sorted_and_capped() -> None:
    refs = {"ip-10", "ip-2", "e3", "e1", "203.0.113.7", "<b>x</b>", "host-1:443", "target"}
    assert listed(refs) == "e1, e3, host-1:443, ip-2, ip-10, target"
    assert len(listed({f"e{i}" for i in range(200)}).split(", ")) == 80


@pytest.mark.parametrize(
    ("code", "says"),
    [
        ("unknown_reference", "relies_on may hold only these: e1, ip-1."),
        ("link", "it held a link or a web address"),
        ("report_required", "Write the report now"),
        ("empty_turn", "Ask for at least one check"),
        ("invalid_answer", "did not match the schema"),
    ],
)
def test_each_refusal_says_what_was_wrong(code: str, says: str) -> None:
    message = correction(code, {"e1", "ip-1"})
    assert message["role"] == "user"
    assert says in message["content"]


def test_the_line_said_before_the_input() -> None:
    line = allowed_line({"ip-1", "e1"}, "relies_on")
    assert line.startswith("The references in this input, the only values relies_on may hold:")
    assert "{" not in line  # the input that follows is the first JSON of the message


def test_every_numbered_reference_is_listed() -> None:
    refs = ["e2", "e10", "c1", "k1", "l1", "r1", "p1", "v1", "ip-1", "203.0.113.7", "<b>"]
    assert listed(refs) == "c1, e2, e10, ip-1, k1, l1, p1, r1, v1"
