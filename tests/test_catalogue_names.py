"""Approximate search of the catalogues' names (level 0 of the local-model analysis):
what a person types finds what KEV, EUVD and CSAF call the product, without a model."""

from __future__ import annotations

import random
import string
import time
from collections.abc import Callable

import pytest
from starlette.testclient import TestClient

from teufelsberg.feeds.names import SIMILAR, Index, normalise, similarity, trigrams

from .test_inventory_items_api import _names, make_client  # noqa: F401 - the fixture
from .test_kev import NOV_01, _source

CATALOGUE = [
    ("fortinet", "fortigate", 3),
    ("fortinet", "fortios", 12),
    ("fortinet", "fortiproxy", 2),
    ("synology", "diskstation manager", 4),
    ("vmware", "esxi", 9),
    ("cisco", "ios xe", 7),
]


def test_names_are_normalised() -> None:
    assert normalise("Fortinet, Inc.") == "fortinet"
    assert normalise("FortiGate-60F") == "fortigate 60f"
    assert normalise("Acme GmbH & Co. KG") == "acme kg"
    assert normalise("Inc.") == "inc"  # nothing but a company form stays itself
    assert trigrams("disk station") == trigrams("diskstation")


@pytest.mark.parametrize(
    ("typed", "expected"),
    [
        ("Forti Gate", ("fortinet", "fortigate")),
        ("fortigate-60f", ("fortinet", "fortigate")),
        ("Fortinet Inc.", ("fortinet", "fortios")),  # the vendor: its largest product first
        ("Disk Station", ("synology", "diskstation manager")),
        ("VMware ESXi 8.0", ("vmware", "esxi")),
    ],
)
def test_what_a_person_types_finds_the_catalogue_name(
    typed: str, expected: tuple[str, str]
) -> None:
    assert Index.of(CATALOGUE).closest(typed, 5)[0] == expected


def test_the_threshold_and_the_vendor_filter() -> None:
    index = Index.of(CATALOGUE)
    assert index.closest("completely unrelated", 5) == []
    for name in index.closest("forti", 10):
        v, p = normalise(name[0]), normalise(name[1])
        best = max(similarity(trigrams("forti"), trigrams(t)) for t in (v, p, f"{v} {p}"))
        assert best >= SIMILAR
    assert index.closest("forti os", 5, vendor="cisco") == []
    assert index.closest("forti os", 1, vendor="fortinet") == [("fortinet", "fortios")]


def test_a_short_name_in_brackets_is_found_by_itself() -> None:
    """KEV writes some products in full with the short name in brackets: three letters
    have too few trigrams to stand out, so the short name is matched as a word."""
    index = Index.of(
        [
            *CATALOGUE,
            ("cisco", "adaptive security appliance (asa)", 4),
            ("cisco", "secure firewall management center (fmc)", 2),
            ("citrix", "application delivery controller (adc) and gateway", 1),
            ("citrix", "netscaler adc and netscaler gateway", 5),
        ]
    )
    assert index.closest("Cisco ASA", 5)[0] == ("cisco", "adaptive security appliance (asa)")
    assert ("citrix", "application delivery controller (adc) and gateway") in index.closest(
        "Citrix ADC", 5
    )
    assert index.closest("asa", 5)[0] == ("cisco", "adaptive security appliance (asa)")
    # another vendor's short name is not this vendor's product
    assert ("cisco", "adaptive security appliance (asa)") not in index.closest("Acme ASA", 5)
    assert index.closest("ASA", 5, vendor="citrix") == []


def test_a_version_or_model_number_does_not_hide_the_name() -> None:
    index = Index.of(
        [
            *CATALOGUE,
            ("microsoft", "windows", 176),
            ("microsoft", "windows cng key isolation service", 1),
            ("microsoft", "exchange server", 20),
        ]
    )
    assert ("microsoft", "windows") in index.closest("Windows Server 2022", 5)
    assert index.closest("Microsoft Windows 11 23H2", 1) == [("microsoft", "windows")]
    # a number alone is still a query of its own
    assert index.closest("2022", 5) == []


def test_sixty_thousand_names_answer_quickly() -> None:
    rng = random.Random(7)  # noqa: S311 - test data, not security

    def word() -> str:
        return "".join(rng.choice(string.ascii_lowercase) for _ in range(rng.randint(4, 12)))

    rows = [(word(), f"{word()} {word()}", rng.randint(1, 50)) for _ in range(60000)]
    rows.append(("fortinet", "fortigate", 3))
    index = Index.of(rows)
    start = time.perf_counter()
    found = index.closest("forti gate", 5)
    elapsed = time.perf_counter() - start
    assert ("fortinet", "fortigate") in found
    assert elapsed < 0.5  # a few tens of ms on x86; room for arm64 and a busy runner


# --- through the API and the product form ---------------------------------------------------


def _client(make_client: Callable[..., TestClient]) -> TestClient:  # noqa: F811
    from .test_inventory_items_api import _wait_for

    c = make_client(sources=_source(NOV_01))
    _wait_for(c, lambda: bool(c.get("/api/v1/inventory/names").json()))
    _names(c, "kev", {(v, p): n for v, p, n in CATALOGUE})
    return c


def test_exact_names_come_first_then_the_approximate_ones(
    make_client: Callable[..., TestClient],  # noqa: F811
) -> None:
    c = _client(make_client)
    found = c.get("/api/v1/inventory/names", params={"q": "fortigate-60f"}).json()
    assert found[0] == {
        "vendor": "fortinet",
        "product": "fortigate",
        "entries": {"kev": 3},
        "match": "approximate",
    }
    mixed = c.get("/api/v1/inventory/names", params={"q": "forti"}).json()
    kinds = [n["match"] for n in mixed]
    assert kinds[: kinds.count("exact")] == ["exact"] * kinds.count("exact")
    assert len({(n["vendor"], n["product"]) for n in mixed}) == len(mixed)  # no repeats
    short = c.get("/api/v1/inventory/names", params={"q": "zz"}).json()
    assert all(n["match"] == "exact" for n in short)  # two letters: no trigrams


def test_the_index_follows_the_stored_names(
    make_client: Callable[..., TestClient],  # noqa: F811
) -> None:
    c = _client(make_client)
    assert c.get("/api/v1/inventory/names", params={"q": "qnap qts"}).json() == []
    _names(c, "kev", {("qnap", "qts"): 5})
    found = c.get("/api/v1/inventory/names", params={"q": "QNAP-QTS"}).json()
    assert [(n["vendor"], n["product"]) for n in found] == [("qnap", "qts")]


def test_the_form_shows_similar_names_escaped(
    make_client: Callable[..., TestClient],  # noqa: F811
) -> None:
    c = _client(make_client)
    _names(c, "kev", {("fortinet", "fortigate"): 3, ("<b>acme</b>", "fortigate"): 1})
    r = c.get(
        "/settings/inventory/names/preview",
        params={"vendor": "Fortinet Inc", "product": "Forti Gate"},
    )
    assert "No catalogue uses this exact name. Similar names:" in r.text
    assert "fortinet / fortigate" in r.text
    assert "KEV 3" in r.text
    assert "<b>acme</b>" not in r.text
    assert "&lt;b&gt;acme&lt;/b&gt;" in r.text
    known = c.get(
        "/settings/inventory/names/preview", params={"vendor": "fortinet", "product": "fortigate"}
    )
    assert "Similar names" not in known.text


def test_the_bench_scores_both_searches_and_sets_aside_absent_pairs(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The yardstick for a model later: it runs on the shipped questions."""
    import importlib.util
    from pathlib import Path

    import yaml

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("names_bench", root / "scripts/names_bench.py")
    assert spec is not None
    assert spec.loader is not None
    bench = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bench)
    queries = yaml.safe_load((root / "tests/data/catalogue_name_queries.yaml").read_text())
    assert len(queries["queries"]) >= 40
    bench.bench(
        [("fortinet", "fortios", 12), ("vmware", "esxi", 9)],
        [
            {"typed": "Forti OS", "expected": ["fortinet", "fortios"]},
            {"typed": "VMware ESXi 8", "expected": ["vmware", "esxi"]},
            {"typed": "Nothing", "expected": ["nobody", "nothing"]},
            # a catalogue with several names for one product: any of them counts
            {"typed": "ESX", "expected": [["vmware", "esx server"], ["vmware", "esxi"]]},
        ],
    )
    out = capsys.readouterr().out
    assert "3 queries scored, 1 absent" in out
    assert "substring    1/3" in out
    assert "trigrams     3/3" in out
