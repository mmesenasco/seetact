"""Requested names that look like the site's domains (level 0, PR B): a closed set of
kinds, the imitated domain kept (it is the organisation's), nothing for names that are
merely different, and bounded work on names an attacker chose.

Domains are from RFC 2606 (example.com, example.org)."""

from __future__ import annotations

import time

import pytest

from teufelsberg.hosts import lookalike

DOMAINS = ("example.com", "example.org")
CYRILLIC_E = chr(0x0435)


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        # look-alike characters
        ("examp1e.com", ("example.com", "homoglyph")),
        ("exarnple.com", ("example.com", "homoglyph")),
        ("ex4mple.net", ("example.com", "typo")),  # 4 is not a look-alike, one letter is
        (f"{CYRILLIC_E}xample.com", ("example.com", "homoglyph")),
        ("xn--xample-2of.com", ("example.com", "homoglyph")),  # the same name, encoded
        # one letter
        ("exmaple.com", ("example.com", "typo")),
        ("exampel.com", ("example.com", "typo")),
        ("examplee.com", ("example.com", "typo")),
        ("exampl.com", ("example.com", "typo")),
        ("eaxmpel.com", None),  # two changes on a 7-letter name
        # another ending
        ("example.co", ("example.com", "tld")),
        ("example.net", ("example.com", "tld")),
        ("example.co.uk", ("example.com", "tld")),
        ("www.example.net", ("example.com", "tld")),
        # the domain inside a longer name
        ("example.com.attacker.test", ("example.com", "embedded")),
        ("login-example-com.attacker.test", ("example.com", "embedded")),
        ("example-login.com", ("example.com", "embedded")),
        ("secure-example.net", ("example.com", "embedded")),
        # nothing
        ("attacker.test", None),
        ("login.attacker.test", None),
        ("examples-of-things.test", None),
        ("localhost-nginx-proxy-manager", None),
        ("203.0.113.7", None),
        ("[2001:db8::1]", None),
        ("nas", None),
        ("", None),
        ("xn--zzzz-!!.com", None),  # broken punycode
    ],
)
def test_lookalike(host: str, expected: tuple[str, str] | None) -> None:
    assert lookalike(host, DOMAINS) == expected


def test_short_names_get_no_typos() -> None:
    # one letter from "acme" is far too many real names
    assert lookalike("acne.com", ("acme.com",)) is None
    assert lookalike("acme.net", ("acme.com",)) == ("acme.com", "tld")


def test_long_names_allow_two_letters() -> None:
    assert lookalike("exampelsshop.com", ("examplesshop.com",)) == ("examplesshop.com", "typo")
    assert lookalike("exmapelsshop.com", ("examplesshop.com",)) == ("examplesshop.com", "typo")


def test_a_subdomain_of_ours_is_compared_by_its_registrable_name() -> None:
    assert lookalike("examp1e.com", ("shop.example.com",)) == ("shop.example.com", "homoglyph")


def _best_time(names: list[str]) -> float:
    best = float("inf")
    for _ in range(3):
        started = time.perf_counter()
        for name in names:
            lookalike(name, DOMAINS)
        best = min(best, time.perf_counter() - started)
    return best


def test_hostile_names_are_cheap() -> None:
    # Compared with ordinary names in the same process, not with a wall-clock budget:
    # a busy CI runner made a fixed one-second budget fail by itself. Long names must
    # cost about what short ones do, never grow with their length.
    hostile = [f"{'a' * 60}{i}.{'b' * 60}.{'c' * 60}.test" for i in range(2_000)]
    hostile += ["x" * 255, "." * 255, "-" * 255]
    ordinary = [f"host{i}.exampel.org" for i in range(len(hostile))]
    assert _best_time(hostile) < 5 * _best_time(ordinary) + 0.05
