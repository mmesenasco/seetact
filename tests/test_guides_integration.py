"""Response guides in the product (ADR 0043): the API, the guide page with the site's
contacts, the event page, the level card, the rules page, and notifications."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select, update
from starlette.testclient import TestClient

from teufelsberg import guides
from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import Event, SiteState
from teufelsberg.engine.model import ConfidenceChanged, LevelChanged
from teufelsberg.notify import render
from teufelsberg.notify.outbox import Outbox

from .conftest import csrf_header, login
from .ingest_support import T0, _process, call, ev, runtime_of
from .test_assets import _sites, make_client  # noqa: F401
from .test_notify import AT, _level_change, _webhook

MSP = {"role": "msp", "name": "Example MSP desk", "phone": "+39 0131 000 002", "hours": "24/7"}


@pytest.fixture
def client(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(make_settings()), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        rev = c.get("/api/v1/sites/default/contacts").json()["revision"]
        c.put("/api/v1/sites/default/contacts", json={"contacts": [MSP], "revision": rev})
        yield c


def test_the_api_lists_and_shows_guides(client: TestClient) -> None:
    listed = client.get("/api/v1/guides").json()["guides"]
    shipped = {p.stem for p in Path(guides.__file__).parent.glob("*.yaml")}
    assert len(listed) == len(shipped)  # every shipped guide, however many rules there are
    assert {
        "id": "guide.level.4",
        "title": listed[[g["id"] for g in listed].index("guide.level.4")]["title"],
        "applies_to": {"level": 4},
        "shipped": True,
    } in listed
    one = client.get("/api/v1/guides/guide.detection_then_c2").json()
    assert one["site"] == "default"
    roles = {r["role"]: r for r in one["roles"]}
    assert roles["msp"]["contacts"][0]["name"] == "Example MSP desk"
    assert client.get("/api/v1/guides/guide.nope").status_code == 404
    assert client.get("/api/v1/guides/guide.level.4?site=moon").status_code == 404


def test_the_guide_page_shows_steps_and_contacts(client: TestClient) -> None:
    page = client.get("/guides/guide.detection_then_c2").text
    assert "A computer with a malware detection is talking to a known control server" in page
    assert "First, in the next fifteen minutes" in page
    assert 'href="tel:+390131000002"' in page
    assert "Nobody set for this site." in page  # internal IT has no contact yet
    assert 'href="/settings/site#contacts"' in page  # admins can add one
    assert " style=" not in page


def test_the_level_card_links_to_what_to_do(client: TestClient) -> None:
    rt = runtime_of(client)

    async def set_state(level: int, confidence: str) -> None:
        async with rt.sessionmaker.begin() as s:
            await s.execute(update(SiteState).values(level=level, confidence=confidence))

    call(client, lambda: set_state(4, "ok"))
    assert 'href="/guides/guide.level.4?site=default"' in client.get("/").text
    call(client, lambda: set_state(2, "ok"))  # worth knowing: its own, calmer guide
    assert 'href="/guides/guide.level.2?site=default"' in client.get("/").text
    call(client, lambda: set_state(1, "ok"))
    assert (
        "/guides/" not in client.get("/").text.split('id="level"', 1)[1].split("</section>", 1)[0]
    )
    call(client, lambda: set_state(2, "unknown"))  # silence is not safety
    assert 'href="/guides/guide.stale?site=default"' in client.get("/").text


def test_every_rule_row_links_to_its_guide(client: TestClient) -> None:
    page = client.get("/settings/rules").text
    rows = page.count('<li class="rule rule-')
    assert rows == page.count('class="rule-guide"')
    assert 'href="/guides/guide.detection_then_c2?site=default"' in page


def test_an_event_shows_its_guide(client: TestClient) -> None:
    from teufelsberg.web.routes import _event_guide

    rt = runtime_of(client)
    by_rule = _event_guide(
        rt,
        "default",
        {
            "category": "malware",
            "influence": {"correlations": [{"rule": "corr.detection_then_c2"}]},
        },
    )
    assert by_rule is not None
    assert by_rule["id"] == "guide.detection_then_c2"
    by_category = _event_guide(
        rt, "default", {"category": "honeypot", "influence": {"correlations": []}}
    )
    assert by_category is not None
    assert by_category["id"] == "guide.category.honeypot"
    assert by_category["roles"][1]["contacts"][0]["name"] == "Example MSP desk"


# --- notifications ----------------------------------------------------------------------


def _guide_for(site: str, level: int | None, missing: bool) -> dict[str, Any] | None:
    return {
        "id": "guide.stale" if missing else f"guide.level.{level}",
        "title": "Some sources have stopped reporting" if missing else f"Level {level}",
        "first": ["Step one.", "Step two.", "Step three."],
        "call": [
            {
                "role": "msp",
                "label": "Managed service provider",
                "contacts": [
                    {"name": "Example MSP desk", "phone": "+39 0131 000 002", "email": ""}
                ],
            }
        ],
    }


def test_a_rise_to_3_or_more_carries_the_first_steps() -> None:
    outbox = Outbox({"soc": _webhook()}, "https://seetact.example.com", guide_for=_guide_for)
    (row,) = outbox.rows("id", "default", _level_change(), level=4, confidence="ok")
    guide = row.payload["guide"]
    assert guide["id"] == "guide.level.4"
    assert guide["first"] == ["Step one.", "Step two.", "Step three."]
    assert guide["link"] == "https://seetact.example.com/guides/guide.level.4?site=default"
    assert guide["call"][0]["contacts"] == []  # the channel did not opt in to personal data


def test_contacts_reach_only_channels_with_personal_data() -> None:
    outbox = Outbox({"soc": _webhook(include_personal_data=True)}, None, guide_for=_guide_for)
    (row,) = outbox.rows("id", "default", _level_change(), level=4, confidence="ok")
    assert row.payload["guide"]["call"][0]["contacts"][0]["name"] == "Example MSP desk"
    text = render.email_message(row.payload, "a@example.com", ["b@example.com"]).get_content()
    assert "What to do now: Level 4" in text
    assert "1. Step one." in text
    assert "Managed service provider: Example MSP desk, +39 0131 000 002" in text


def test_no_guide_when_the_level_falls_or_stays_low() -> None:
    outbox = Outbox({"soc": _webhook()}, None, guide_for=_guide_for)
    fall = LevelChanged(
        at=AT,
        from_level=4,
        to_level=3,
        reason_template="level.fall.decay",
        reason_params={"from": 4, "to": 3},
        explanation={"triggers": [], "contributions": []},
    )
    (row,) = outbox.rows("id", "default", fall, level=3, confidence="ok")
    assert row.payload["guide"] is None
    low = LevelChanged(
        at=AT,
        from_level=1,
        to_level=2,
        reason_template="level.rise.score",
        reason_params={"from": 1, "to": 2},
        explanation={"triggers": [], "contributions": []},
    )
    rows = outbox.rows("id", "default", low, level=2, confidence="ok")
    assert all(r.payload["guide"] is None for r in rows)


def test_a_confidence_drop_carries_the_missing_data_guide() -> None:
    outbox = Outbox({"soc": _webhook()}, None, guide_for=_guide_for)
    change = ConfidenceChanged(
        at=AT,
        from_state="ok",
        to_state="degraded",
        reason_template="confidence.stale",
        reason_params={"stale": ["fw"]},
        stale_source_ids=["s-1"],
    )
    rows = outbox.rows("id", "default", change, level=2, confidence="degraded")
    assert rows
    assert rows[0].payload["guide"]["id"] == "guide.stale"
    slack = render.slack_body(rows[0].payload).decode()
    assert "What to do now: Some sources have stopped reporting" in slack


def test_the_running_app_builds_the_guide_with_the_site_contacts(client: TestClient) -> None:
    from teufelsberg.guides_api import notification_guide

    doc = notification_guide(runtime_of(client), "default", level=5)
    assert doc is not None
    assert doc["id"] == "guide.level.5"
    assert len(doc["first"]) == 3
    msp = next(r for r in doc["call"] if r["role"] == "msp")
    assert msp["contacts"][0]["phone"] == "+39 0131 000 002"


def test_an_installation_guide_replaces_the_shipped_one(
    make_settings: Callable[..., Settings], tmp_path: Path
) -> None:
    (tmp_path / "ours.yaml").write_text(
        """\
id: guide.level.4
applies_to: {level: 4}
title: Our own level 4 plan
summary: Call the duty phone first.
first: [Call the duty phone.]
contain: [Follow the duty officer.]
escalate: {when: [Always.], call: [management]}
""",
        encoding="utf-8",
    )
    (tmp_path / "broken.yaml").write_text("id: guide.x\n", encoding="utf-8")
    settings = make_settings(guides={"directory": str(tmp_path)})
    with TestClient(create_app(settings)) as c:
        login(c)
        assert c.get("/api/v1/guides/guide.level.4").json()["title"] == "Our own level 4 plan"
        assert runtime_of(c).guides.problems
        assert runtime_of(c).guides.problems[0].startswith("broken.yaml")


# --- conditional steps on the event page (ADR 0043, point 9) -------------------------------


@pytest.fixture
def facts_client(make_client: Callable[..., TestClient]) -> Iterator[TestClient]:  # noqa: F811
    inventory = [{"vendor": "Acme", "product": "VPN", "exposed": True, "addresses": ["192.0.2.1"]}]
    with make_client(sites=_sites(inventory=inventory, ot_networks=["192.0.2.128/25"])) as c:
        login(c)
        yield c


def _event_page(client: TestClient, event: dict[str, Any], minute: int) -> str:
    _process(client, [event], T0 + timedelta(minutes=minute))
    rt = runtime_of(client)

    async def last() -> str:
        async with rt.sessionmaker() as s:
            return str(await s.scalar(select(Event.id).order_by(Event.received_at.desc()).limit(1)))

    return client.get(f"/events/{call(client, last)}").text.split('id="what-to-do"', 1)[1]


def test_the_event_page_adds_the_steps_its_facts_meet(facts_client: TestClient) -> None:
    outside = _event_page(
        facts_client,
        ev(actor="198.51.100.7", category="honeypot", type_="login_attempt", target="192.0.2.60"),
        0,
    )
    assert "Block the address on the firewall and check in Events" in outside
    assert "Find the device behind the address" not in outside
    assert "Someone has read the decoy credentials" not in outside
    assert 'class="guide-if"' not in outside  # nothing labelled on an event page

    decoy = _event_page(
        facts_client,
        ev(
            actor="192.0.2.70",
            category="honeypot",
            type_="decoy_login",
            target="192.0.2.60",
            attributes={"decoy_credential": True},
        ),
        1,
    )
    assert "Find the device behind the address" in decoy
    assert "Someone has read the decoy credentials" in decoy
    assert "Block the address on the firewall and check in Events" not in decoy


def test_facts_read_the_zone_and_the_exposure_of_the_site_side(facts_client: TestClient) -> None:
    from teufelsberg.guides_api import facts_of

    rt = runtime_of(facts_client)

    async def facts(**fields: Any) -> frozenset[str]:
        site_id = rt.site_ids["default"]
        event = Event(site_id=site_id, actor_internal=False, attributes={}, **fields)
        return await facts_of(rt, "default", event)

    assert call(facts_client, lambda: facts(actor="198.51.100.7", target="192.0.2.1")) == {
        "actor_outside",
        "asset_exposed",
    }
    assert call(facts_client, lambda: facts(actor="198.51.100.7", target="192.0.2.200")) == {
        "actor_outside",
        "asset_ot",
    }
    assert call(facts_client, lambda: facts(actor=None, target="host-without-address")) == set()


def test_the_guide_page_labels_the_conditional_steps(client: TestClient) -> None:
    page = client.get("/guides/guide.category.honeypot").text
    assert 'class="guide-if"' in page
    assert "If a decoy credential was used: Check where the decoy credentials were stored" in page
    assert "If the address is outside your network: Block the address on the firewall" in page
    assert " style=" not in page
