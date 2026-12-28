"""The live display's feed (ADR 0041): short names, the tool, and the rows that weigh on the
level. Grouping happens in the page's script (``display-feed.js``), checked here with Node
when it is installed."""

from __future__ import annotations

import json
import shutil
import subprocess
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from teufelsberg import display_data
from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import EngineInput
from teufelsberg.engine.model import EventSeen
from teufelsberg.engine.pipeline import CORRELATION_SOURCE
from teufelsberg.engine.service import dump_input
from teufelsberg.plugins.registry import available_plugins

from .conftest import csrf_header, login
from .ingest_support import call, push, runtime_of

STATIC = Path(__file__).resolve().parent.parent / "src/teufelsberg/web/static"
CANARY = {
    "local_time_adjusted": "2026-12-07 09:41:05.000000",
    "logtype": 4002,
    "src_host": "203.0.113.7",
    "dst_host": "192.0.2.10",
    "dst_port": 22,
    "node_id": "nas-backup",
    "logdata": {"USERNAME": "root", "PASSWORD": "hunter2"},
}


@pytest.fixture
def client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _feed(c: TestClient) -> list[dict[str, Any]]:
    r = c.get("/api/v1/display/feed", params={"site": "default"})
    assert r.status_code == 200, r.text
    return list(r.json()["items"])


def _summary(c: TestClient) -> dict[str, Any]:
    display_data.forget(runtime_of(c))
    r = c.get("/api/v1/display/summary", params={"site": "default"})
    assert r.status_code == 200, r.text
    return dict(r.json())


def _hit(c: TestClient, members: tuple[str, ...]) -> None:
    rt = runtime_of(c)
    hit = EventSeen(
        at=datetime.now(UTC) - timedelta(minutes=1),
        event_id="hit-1",
        source_id=CORRELATION_SOURCE,
        category="correlation",
        type="corr.recon_then_access",
        severity=60,
        actor="203.0.113.7",
        target="192.0.2.10",
        attributes={},
        members=members,
    )

    async def go() -> None:
        async with rt.sessionmaker.begin() as s:
            kind, payload = dump_input(hit)
            s.add(
                EngineInput(
                    site_id=rt.site_ids["default"],
                    seq=10_000,
                    at=hit.at,
                    kind=kind,
                    payload=payload,
                    config_version="t",
                )
            )

    call(c, go)


# --- what a row says ---------------------------------------------------------------------


def test_a_row_names_the_tool_and_the_short_type(client: TestClient) -> None:
    assert push(client, "canary", CANARY).status_code == 202
    (item,) = _feed(client)
    assert item["tool"] == "OpenCanary"
    assert item["type"].startswith("opencanary")
    assert item["short_type"] == item["type"]  # no vendor prefix to take away


@pytest.mark.parametrize(
    ("full", "short"),
    [
        ("crowdsecurity/http-admin-interface-probing", "http-admin-interface-probing"),
        ("LePresidente/http-generic-403-bf", "http-generic-403-bf"),
        ("fortigate.ips", "fortigate.ips"),
        ("a/b/c", "b/c"),
        ("/odd", "/odd"),
    ],
)
def test_the_vendor_prefix_is_left_out(full: str, short: str) -> None:
    assert display_data.short_type(full) == short


def test_every_tool_has_a_short_label() -> None:
    """The label sits in a narrow column of a wall screen: a product name, not a title."""
    for name, cls in available_plugins().items():
        label = display_data.tool_label(name, cls)
        assert 0 < len(label) <= 16, (name, label)
    assert display_data.tool_label("taxii-feed", available_plugins()["taxii-feed"]) == "TAXII"


# --- rows that weigh on the level --------------------------------------------------------


def test_an_event_that_raised_the_level_is_marked(client: TestClient) -> None:
    service = runtime_of(client).engine_service
    assert service is not None
    now = datetime.now(UTC)
    call(client, lambda: service.step(now))
    assert push(client, "canary", CANARY).status_code == 202
    call(client, lambda: service.step(now + timedelta(seconds=30)))
    (item,) = _feed(client)
    marks = _summary(client)["feed_marks"]
    assert item["id"] in marks["raised"]
    assert item["id"] not in marks["correlated"]


def test_an_event_in_a_correlation_is_marked(client: TestClient) -> None:
    assert push(client, "canary", CANARY).status_code == 202
    (item,) = _feed(client)
    _hit(client, (item["id"], "gone-event"))
    marks = _summary(client)["feed_marks"]
    assert item["id"] in marks["correlated"]
    assert "gone-event" in marks["correlated"]  # ids only: the page keeps what it shows


def test_the_marks_are_bounded(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(display_data, "MAX_MARKS", 2)
    _hit(client, ("a", "b", "c", "d"))
    marks = _summary(client)["feed_marks"]
    assert len(marks["correlated"]) == 2
    assert marks["raised"] == []


# --- grouping in the page ----------------------------------------------------------------


def _node(script: str) -> Any:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is not installed")
    module = STATIC / "display-feed.js"
    out = subprocess.run(  # noqa: S603 - our own script and the test's own code
        [node, "-e", f"const F = require({json.dumps(str(module))});\n{script}"],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return json.loads(out.stdout)


EVENTS = """
const t = (s) => new Date(Date.UTC(2026, 11, 7, 4, 20, s)).toISOString();
const ev = (i, s, type, extra) => Object.assign({
  id: "e" + i, received_at: t(s), type: "crowdsecurity/" + type, short_type: type,
  tool: "CrowdSec", severity: 30, band: {key: "low"}, count: 1, actor: "198.51.100.7",
  actor_internal: false, peer: null, country: "US", target: "ha.example.org",
  outcome: "blocked", ioc: false, c2: false, dismissed: false, expected: false
}, extra || {});
"""


def test_one_actor_trying_several_types_is_one_row() -> None:
    rows = _node(
        EVENTS
        + """
const g = F.start(ev(1, 0, "http-probing"));
for (const [i, s, type] of [[2, 10, "http-wordpress-scan"], [3, 20, "http-probing"],
    [4, 25, "http-sensitive-files"], [5, 31, "http-crawl-non_statics"]]) {
  const e = ev(i, s, type);
  if (!F.fits(g, e)) throw new Error("should fit");
  F.add(g, e);
}
console.log(JSON.stringify({count: g.count, types: g.types, ids: g.ids, shown: F.types(g, 3)}));
"""
    )
    assert rows["count"] == 5
    assert rows["types"] == [
        "http-probing",
        "http-wordpress-scan",
        "http-sensitive-files",
        "http-crawl-non_statics",
    ]
    assert rows["ids"] == ["e1", "e2", "e3", "e4", "e5"]
    assert rows["shown"] == {"names": rows["types"][:3], "more": 1}


def test_a_group_never_hides_what_matters() -> None:
    """A C2 contact, a listed address or a severe type inside a group marks the whole row."""
    g = _node(
        EVENTS
        + """
const g = F.start(ev(1, 0, "http-probing"));
F.add(g, ev(2, 5, "http-bad", {severity: 80, band: {key: "high"}, ioc: true}));
F.add(g, ev(3, 9, "http-probing", {c2: true}));
F.add(g, ev(4, 12, "http-probing"));
console.log(JSON.stringify(g));
"""
    )
    assert g["ioc"] is True
    assert g["c2"] is True
    assert g["severity"] == 80
    assert g["band"] == {"key": "high"}


def test_what_splits_a_group() -> None:
    out = _node(
        EVENTS
        + """
const g = F.start(ev(1, 0, "http-probing"));
console.log(JSON.stringify([
  F.fits(g, ev(2, 10, "x", {actor: "198.51.100.8"})),
  F.fits(g, ev(3, 10, "x", {target: "203.0.113.10:443"})),
  F.fits(g, ev(4, 10, "x", {outcome: "not_blocked"})),
  F.fits(g, ev(5, 10, "x", {dismissed: true})),
  F.fits(g, ev(6, 10, "x", {expected: true})),
  F.fits(g, ev(7, 0, "x", {received_at: t(181)})),
  F.fits(g, ev(8, 50, "x", {tool: "Suricata"})),
]));
"""
    )
    # another actor, target, outcome or state, or over two minutes later: a new row; the
    # same actor seen by another tool stays on it
    assert out == [False, False, False, False, False, False, True]


def test_seen_joins_what_another_tool_stopped() -> None:
    out = _node(
        EVENTS
        + """
const g = F.start(ev(1, 0, "x.scan", {outcome: "seen", tool: "Suricata"}));
const joins = F.fits(g, ev(2, 5, "y.scan", {outcome: "blocked", tool: "CrowdSec"}));
F.add(g, ev(2, 5, "y.scan", {outcome: "blocked", tool: "CrowdSec"}));
console.log(JSON.stringify([joins, g.outcome, g.tools,
  F.fits(g, ev(3, 6, "x", {outcome: "seen"})),
  F.fits(g, ev(4, 6, "x", {outcome: "not_blocked"})),
  F.fits(g, ev(5, 6, "x", {outcome: "seen", actor: "203.0.113.200", network: "n"}))]));
"""
    )
    # the last one is a neighbour: what stopped one address says nothing of another
    assert out == [True, "blocked", ["Suricata", "CrowdSec"], True, False, False]


def test_a_row_says_the_furthest_of_its_events() -> None:
    out = _node(
        EVENTS
        + """
const r = (...all) => { const g = F.start(ev(0, 0, "a", {reach: all[0]}));
  all.slice(1).forEach((x, i) => F.add(g, ev(i + 1, 1, "a", {reach: x}))); return g.reach; };
console.log(JSON.stringify([r("knock", "knock"), r("knock", null), r("knock", "aimed", "knock"),
  r("inside", "aimed"), r(null, "knock")]));
"""
    )
    # an event nobody can place keeps the row from reading as harmless tries
    assert out == ["knock", None, "aimed", "inside", None]


def test_the_ids_a_row_keeps_are_bounded() -> None:
    n = _node(
        EVENTS
        + """
const g = F.start(ev(0, 0, "a"));
for (let i = 1; i < 200; i++) F.add(g, ev(i, 0, "a"));
console.log(JSON.stringify([g.ids.length, g.count, g.tools]));
"""
    )
    assert n == [F_MAX_IDS, 200, ["CrowdSec"]]


F_MAX_IDS = 50
