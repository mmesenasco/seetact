"""Rules that read indicator matches (ADR 0040): a sign-in from a listed address, and
an internal host reaching a listed address."""

from __future__ import annotations

from .test_engine import at, engine, event, run


def test_a_successful_signin_from_a_listed_address_is_level_four() -> None:
    e = engine()
    run(
        e,
        event(
            at(),
            "s-idp",
            category="authentication",
            severity=20,
            outcome="success",
            ioc_match=True,
            ioc_on="actor",
        ),
    )
    assert e.level == 4


def test_failed_signins_or_unlisted_ones_are_not() -> None:
    e = engine()
    run(
        e,
        event(
            at(), "s-idp", category="authentication", severity=20, outcome="failure", ioc_match=True
        ),
        event(at(minutes=1), "s-idp", category="authentication", severity=20, outcome="success"),
    )
    assert e.level < 4


def test_engine_sees_which_side_is_listed() -> None:
    from teufelsberg.engine.service import engine_attributes

    seen = engine_attributes({"ioc_match": True, "ioc_on": "peer", "ioc_feeds": ["ti"]})
    assert seen == {"ioc_match": True, "ioc_on": "peer"}  # feed names stay on the event
