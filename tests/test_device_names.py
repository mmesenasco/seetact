"""The product proposed for a device found by DHCP or ARP (ADR 0064, point 7): always a
name the catalogues hold, nothing for phones, computers and default host names, and
nothing rather than a guess among a vendor's many products."""

from __future__ import annotations

import importlib.util
import sys
from collections.abc import Sequence
from pathlib import Path

import pytest
import yaml

from teufelsberg.feeds import device_names as d
from teufelsberg.feeds.names import Index

ROWS = [
    ("synology", "diskstation manager (dsm)", 1),
    ("fortinet", "fortios", 9),
    ("fortinet", "fortiweb", 3),
    ("fortinet", "fortimail", 1),
    ("qnap", "qts", 1),
    ("qnap", "network attached storage (nas)", 4),
    ("qnap systems", "helpdesk", 1),
    ("hikvision", "security cameras web server", 1),
    ("d-link", "dns-320 device", 1),
    ("d-link", "dir-859 router", 2),
    ("tp-link", "archer ax21", 1),
    ("yealink", "device management", 1),
    ("veeam", "backup & replication", 4),
    ("dell", "dbutil driver", 1),
    ("hewlett packard (hp)", "openview network node manager", 1),
]
INDEX = Index.of(ROWS)
VENDORS = {v for v, _p, _n in ROWS}


@pytest.mark.parametrize(
    ("hostname", "words"),
    [
        ("FortiGate-60F", "fortigate 60f"),
        ("DS920", "ds920 ds"),
        ("nas-backup.local", ""),
        ("cam-01.fritz.box", ""),
        ("esxi-01", "esxi"),
        ("DNS-320", "dns 320"),
        ("sw-3c2af41b2c3d", ""),  # a MAC address is not a word
        (None, ""),
        ("", ""),
        ("x" * 300, "x" * 63),
    ],
)
def test_the_words_of_a_host_name(hostname: str | None, words: str) -> None:
    assert d.hostname_words(hostname) == words


@pytest.mark.parametrize(
    "hostname",
    ["iPhone-di-Anna", "android-3f2a9c1e7b", "DESKTOP-4F7K2LQ", "ESP_1A2B3C", "raspberrypi"],
)
def test_a_persons_device_or_a_default_name_says_nothing(hostname: str) -> None:
    assert d.hostname_words(hostname) is None
    # not even through the card's vendor
    assert d.by_trigrams(INDEX, frozenset({"synology"}), d.hostname_words(hostname)) is None


@pytest.mark.parametrize(
    ("ieee", "vendors"),
    [
        ("Synology Incorporated", {"synology"}),
        ("Hangzhou Hikvision Digital Technology Co.,Ltd.", {"hikvision"}),
        ("QNAP Systems, Inc.", {"qnap", "qnap systems"}),
        ("TP-LINK TECHNOLOGIES CO.,LTD.", {"tp-link"}),
        ("D-Link International", {"d-link"}),
        ("Hewlett Packard", {"hewlett packard (hp)"}),
        ("Routerboard.com", set()),
        (None, set()),
    ],
)
def test_the_registry_name_is_the_catalogue_vendor(ieee: str | None, vendors: set[str]) -> None:
    assert d.card_vendors(ieee, VENDORS) == vendors


def test_a_vendor_with_one_product_and_no_words() -> None:
    assert d.by_trigrams(INDEX, frozenset({"synology"}), "") == d.Proposal(
        "synology", "diskstation manager (dsm)", "vendor", 1.0
    )
    assert d.rule(INDEX, frozenset({"fortinet"})) is None  # several: no guess


def test_the_host_name_picks_among_the_vendors_products() -> None:
    found = d.by_trigrams(INDEX, frozenset({"d-link"}), d.hostname_words("DNS-320"))
    assert found is not None
    assert (found.vendor, found.product, found.basis) == (
        "d-link",
        "dns-320 device",
        "name",
    )


def test_a_host_name_that_matches_nothing_gives_nothing() -> None:
    # Yealink holds one product, but a phone's host name is not that server
    assert d.by_trigrams(INDEX, frozenset({"yealink"}), d.hostname_words("SIP-T46S")) is None
    assert d.by_trigrams(INDEX, frozenset({"hewlett packard (hp)"}), "hp laserjet m404") is None


def test_software_on_a_servers_card() -> None:
    found = d.by_trigrams(INDEX, frozenset({"dell"}), d.hostname_words("veeam-backup"))
    assert found is not None
    assert (found.vendor, found.product) == ("veeam", "backup & replication")


def test_without_a_vendor_only_a_close_name() -> None:
    found = d.by_trigrams(INDEX, frozenset(), "archer ax21")
    assert found is not None
    assert found.vendor == "tp-link"
    assert d.by_trigrams(INDEX, frozenset(), "pfsense") is None


def scores_for(best: dict[tuple[str, str], float]) -> d.Scores:
    def scores(_q: str) -> Sequence[float]:
        return [best.get(name, 0.1) for name in INDEX.names]

    return scores


def test_the_model_when_one_name_leads() -> None:
    scores = scores_for({("fortinet", "fortios"): 0.8, ("fortinet", "fortiweb"): 0.6})
    found = d.by_model(INDEX, frozenset({"fortinet"}), "fgt", "fortinet", scores)
    assert found is not None
    assert (found.product, found.basis) == ("fortios", "model")


def test_the_model_says_nothing_when_names_are_close() -> None:
    scores = scores_for({("fortinet", "fortios"): 0.80, ("fortinet", "fortiweb"): 0.78})
    assert d.by_model(INDEX, frozenset({"fortinet"}), "fgt", "fortinet", scores) is None


def test_the_model_needs_more_without_a_vendor() -> None:
    near = scores_for({("veeam", "backup & replication"): 0.7})
    assert d.by_model(INDEX, frozenset(), "vbr", "", near) is None
    nearer = scores_for({("veeam", "backup & replication"): 0.8})
    found = d.by_model(INDEX, frozenset(), "vbr", "", nearer)
    assert found is not None
    assert found.vendor == "veeam"


def test_the_model_never_answers_for_a_persons_device() -> None:
    def never(_q: str) -> Sequence[float]:
        raise AssertionError("not asked")

    assert d.by_model(INDEX, frozenset({"synology"}), None, "synology", never) is None


def test_trigrams_first_then_the_model() -> None:
    def never(_q: str) -> Sequence[float]:
        raise AssertionError("not asked")

    found = d.by_model(INDEX, frozenset({"d-link"}), "dns 320", "d link", never)
    assert found is not None
    assert found.basis == "name"


def _bench() -> object:
    path = Path(__file__).resolve().parents[1] / "scripts" / "names_bench.py"
    spec = importlib.util.spec_from_file_location("names_bench", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["names_bench"] = module
    spec.loader.exec_module(module)
    return module


def test_the_questions_are_well_formed() -> None:
    path = Path(__file__).parent / "data" / "device_product_queries.yaml"
    devices = yaml.safe_load(path.read_text())["devices"]
    assert len(devices) >= 50
    bench = _bench()
    for item in devices:
        assert set(item) == {"vendor", "hostname", "expected"}
        if item["expected"] is not None:
            assert bench.pairs(item["expected"])  # type: ignore[attr-defined]


def test_the_bench_counts(capsys: pytest.CaptureFixture[str]) -> None:
    bench = _bench()
    devices = [
        {
            "vendor": "Synology Incorporated",
            "hostname": "DS920",
            "expected": ["synology", "diskstation manager (dsm)"],
        },
        {"vendor": "Yealink Network Technology", "hostname": "SIP-T46S", "expected": None},
        {"vendor": "Fortinet, Inc.", "hostname": "FGT60F", "expected": ["fortinet", "fortios"]},
        {"vendor": None, "hostname": "x", "expected": ["nobody", "nothing"]},
    ]
    counts = bench.devices_bench(ROWS, devices)  # type: ignore[attr-defined]
    assert counts["vendor"] == {"right": 1, "wrong": 0, "silent": 1, "wrong_none": 1}
    # a host name the vendor's one product does not match: trigrams say nothing
    assert counts["trigrams"] == {"right": 0, "wrong": 0, "silent": 2, "wrong_none": 0}
    assert "absent: - / x" in capsys.readouterr().out
