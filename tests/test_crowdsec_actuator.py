"""The CrowdSec responder (ADR 0072, point 5) against a fake Local API.

A machine logs in, creates an alert carrying one ``ban`` decision, and the undo deletes
that decision. Fixtures use documentation addresses (RFC 5737).
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from contextlib import nullcontext
from pathlib import Path
from typing import Any

import httpx2
import pytest
from starlette.testclient import TestClient

from teufelsberg.collectors.crowdsec.actuator import CrowdSecActuator, CrowdSecActuatorOptions
from teufelsberg.collectors.crowdsec.plugin import CrowdSecCollector
from teufelsberg.config import Settings
from teufelsberg.plugins.actuators import ActionRequest, ActuatorError, available_actuators
from teufelsberg.plugins.api import PluginLog

from .conftest import csrf_header, login

PASSWORD = "machine-password-never-shown-0123456789"
TOKEN = "jwt-token-0123456789"
ADDRESS = "203.0.113.7"


class Lapi:
    """A fake Local API: one machine, alerts with decisions, an allowlist."""

    def __init__(self) -> None:
        self.alerts: dict[int, dict[str, Any]] = {}
        self.decisions: dict[int, dict[str, Any]] = {}
        self.calls: list[tuple[str, str, Any]] = []
        self.password = PASSWORD
        self.allowlist: set[str] = set()
        self.redirect = False
        self.huge = False

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content) if request.content else None
        path = request.url.path
        self.calls.append((request.method, path, body))
        if self.redirect:
            return httpx2.Response(302, headers={"Location": "https://elsewhere.example/"})
        if path == "/v1/watchers/login":
            if body != {"machine_id": "seetact", "password": self.password}:
                return httpx2.Response(401, json={"code": 401, "message": "incorrect"})
            return httpx2.Response(200, json={"code": 200, "expire": "x", "token": TOKEN})
        if request.headers.get("Authorization") != f"Bearer {TOKEN}":
            return httpx2.Response(401, json={"message": "no token"})
        if self.huge:
            return httpx2.Response(200, content=b"[" + b"0," * 200_000 + b"0]")
        if path == "/v1/alerts" and request.method == "POST":
            ids = []
            for alert in body:
                aid = len(self.alerts) + 1
                kept = []
                for d in alert["decisions"]:
                    if d["value"] in self.allowlist:
                        continue
                    did = 100 + len(self.decisions) + 1
                    self.decisions[did] = {**d, "id": did}
                    kept.append(self.decisions[did])
                self.alerts[aid] = {**alert, "id": aid, "decisions": kept}
                ids.append(str(aid))
            return httpx2.Response(201, json=ids)
        if path == "/v1/alerts" and request.method == "GET":
            q = request.url.params
            found = [
                a
                for a in self.alerts.values()
                if a["scenario"] == q.get("scenario")
                and (q.get("value") is None or a["source"]["value"] == q.get("value"))
                and any(d["id"] in self.decisions for d in a["decisions"])
            ]
            return httpx2.Response(200, json=found or None)
        if path.startswith("/v1/alerts/"):
            aid = int(path.rsplit("/", 1)[1])
            alert = self.alerts.get(aid)
            return httpx2.Response(200, json=alert) if alert else httpx2.Response(404)
        if path.startswith("/v1/decisions/") and request.method == "DELETE":
            did = int(path.rsplit("/", 1)[1])
            gone = self.decisions.pop(did, None)
            return httpx2.Response(200, json={"nbDeleted": "1" if gone else "0"})
        return httpx2.Response(404)


class Log:
    def __init__(self) -> None:
        self.lines: list[tuple[str, dict[str, Any]]] = []

    def info(self, event: str, **kw: Any) -> None:
        self.lines.append((event, kw))

    warning = error = info


class Ctx:
    def __init__(self, secret: str = PASSWORD) -> None:
        self.actuator_name = "lapi"
        self.options = CrowdSecActuatorOptions.model_validate(
            {"lapi_url": "http://lapi.example:8080", "password_file": "@stored"}
        ).model_dump()
        self._secret = secret
        self.log: PluginLog = Log()

    def secret(self, option: str) -> str:
        assert option == "password_file"
        return self._secret


@pytest.fixture
def lapi() -> Iterator[Lapi]:
    fake = Lapi()
    CrowdSecActuator.transport = httpx2.MockTransport(fake)
    yield fake
    CrowdSecActuator.transport = None


def _req(scope: str = "ip", value: str = ADDRESS, key: str = "p1") -> ActionRequest:
    return ActionRequest(
        key=key,
        action="block_address" if scope == "ip" else "block_network",
        scope=scope,  # type: ignore[arg-type]
        value=value,
        duration_s=4 * 3600,
        reason="seetact case 0123abcd",
    )


async def test_it_is_installed() -> None:
    cls = available_actuators()["crowdsec"]
    assert cls is CrowdSecActuator
    assert set(cls.actions) == {"block_address", "block_network"}
    assert cls.actions["block_address"].default_s == 4 * 3600
    assert cls.actions["block_address"].max_s == 24 * 3600


async def test_a_ban_is_an_alert_with_one_decision(lapi: Lapi) -> None:
    result = await CrowdSecActuator().execute(Ctx(), _req())
    assert result.ref == "101"
    ((_m, _p, login), _search, (method, path, body), (_g, read, _b)) = lapi.calls
    assert login == {"machine_id": "seetact", "password": PASSWORD}
    assert (method, path, read) == ("POST", "/v1/alerts", "/v1/alerts/1")
    (alert,) = body
    assert alert["scenario"] == "seetact/block_address"
    assert alert["source"] == {"scope": "Ip", "value": ADDRESS}
    assert alert["message"].endswith("(seetact proposal p1)")
    (decision,) = alert["decisions"]
    assert decision == {
        "duration": "4h0m0s",
        "origin": "cscli",
        "scenario": "seetact/block_address",
        "scope": "Ip",
        "type": "ban",
        "value": ADDRESS,
    }


async def test_a_range(lapi: Lapi) -> None:
    await CrowdSecActuator().execute(Ctx(), _req("range", "203.0.113.0/24"))
    (decision,) = lapi.alerts[1]["decisions"]
    assert (decision["scope"], decision["value"]) == ("Range", "203.0.113.0/24")
    assert lapi.alerts[1]["scenario"] == "seetact/block_network"


async def test_the_same_key_never_bans_twice(lapi: Lapi) -> None:
    first = await CrowdSecActuator().execute(Ctx(), _req())
    again = await CrowdSecActuator().execute(Ctx(), _req())
    assert first.ref == again.ref
    assert len(lapi.alerts) == 1
    other = await CrowdSecActuator().execute(Ctx(), _req(key="p2"))
    assert other.ref != first.ref


async def test_an_allowlisted_address_is_not_applied(lapi: Lapi) -> None:
    lapi.allowlist.add(ADDRESS)
    with pytest.raises(ActuatorError) as caught:
        await CrowdSecActuator().execute(Ctx(), _req())
    assert caught.value.code == "not_applied"


async def test_undo_deletes_the_decision_and_a_gone_one_is_fine(lapi: Lapi) -> None:
    result = await CrowdSecActuator().execute(Ctx(), _req())
    await CrowdSecActuator().undo(Ctx(), _req(), result.ref)
    assert lapi.decisions == {}
    assert lapi.calls[-1][:2] == ("DELETE", "/v1/decisions/101")
    await CrowdSecActuator().undo(Ctx(), _req(), result.ref)  # already gone: still undone
    with pytest.raises(ActuatorError) as caught:
        await CrowdSecActuator().undo(Ctx(), _req(), "../alerts")
    assert caught.value.code == "no_reference"


async def test_a_changed_password_is_unauthorized(lapi: Lapi) -> None:
    with pytest.raises(ActuatorError) as caught:
        await CrowdSecActuator().execute(Ctx(secret="old"), _req())
    assert caught.value.code == "unauthorized"
    assert PASSWORD not in str(caught.value)


async def test_check_writes_nothing(lapi: Lapi) -> None:
    assert (await CrowdSecActuator().check(Ctx())).ok
    assert {m for m, _p, _b in lapi.calls} == {"POST", "GET"}
    assert [p for m, p, _b in lapi.calls if m == "POST"] == ["/v1/watchers/login"]
    assert lapi.alerts == {}


async def test_a_redirect_is_never_followed(lapi: Lapi) -> None:
    lapi.redirect = True
    with pytest.raises(ActuatorError) as caught:
        await CrowdSecActuator().execute(Ctx(), _req())
    assert caught.value.code == "refused"
    assert len(lapi.calls) == 1  # the password went nowhere else


async def test_a_huge_answer_is_refused(lapi: Lapi) -> None:
    lapi.huge = True
    with pytest.raises(ActuatorError) as caught:
        await CrowdSecActuator().execute(Ctx(), _req())
    assert caught.value.code == "bad_answer"


@pytest.mark.parametrize(
    ("answer", "code"),
    [
        (httpx2.Response(200, content=b"not json"), "bad_answer"),
        (httpx2.Response(200, json={"code": 200}), "bad_answer"),
        (httpx2.Response(503), "server_error"),
    ],
)
async def test_bad_login_answers(answer: httpx2.Response, code: str) -> None:
    CrowdSecActuator.transport = httpx2.MockTransport(lambda _r: answer)
    try:
        with pytest.raises(ActuatorError) as caught:
            await CrowdSecActuator().execute(Ctx(), _req())
        assert caught.value.code == code
    finally:
        CrowdSecActuator.transport = None


async def test_unreachable_and_timeout() -> None:
    def down(_r: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError("refused")

    def slow(_r: httpx2.Request) -> httpx2.Response:
        raise httpx2.ReadTimeout("slow")

    for handler, code in ((down, "unreachable"), (slow, "timeout")):
        CrowdSecActuator.transport = httpx2.MockTransport(handler)
        try:
            with pytest.raises(ActuatorError) as caught:
                await CrowdSecActuator().execute(Ctx(), _req())
            assert caught.value.code == code
        finally:
            CrowdSecActuator.transport = None


async def test_it_bans_addresses_and_ranges_only(lapi: Lapi) -> None:
    req = ActionRequest(
        key="p1",
        action="revoke_sessions",
        scope="account",
        value="account",
        duration_s=3600,
        reason="x",
    )
    with pytest.raises(ActuatorError) as caught:
        await CrowdSecActuator().execute(Ctx(), req)
    assert caught.value.code == "unsupported"
    assert lapi.calls == []


def test_the_collector_ignores_seetacts_own_alerts() -> None:
    """When CrowdSec notifies every alert, seetact's bans come back: they are seetact's
    actions, not detections, and never feed the level."""
    own = {
        "scenario": "seetact/block_address",
        "message": "seetact case 0123abcd (seetact proposal p1)",
        "events_count": 1,
        "start_at": "2026-12-14T10:00:00Z",
        "stop_at": "2026-12-14T10:00:00Z",
        "source": {"scope": "Ip", "value": ADDRESS, "ip": ADDRESS},
        "decisions": [{"type": "ban", "value": ADDRESS, "scope": "Ip", "duration": "4h"}],
    }
    detection = {**own, "scenario": "crowdsecurity/ssh-bf", "message": "Ip " + ADDRESS}
    events = CrowdSecCollector().parse_push(json.dumps([own, detection]).encode())
    assert len(events) == 1
    assert "ssh" in json.dumps(events[0].model_dump(mode="json"))


def test_setup_steps_never_carry_a_secret() -> None:
    steps = CrowdSecActuator().setup({"machine_id": "seetact"})
    text = "\n".join(s.content for s in steps)
    assert "cscli machines add seetact --password" in text
    assert PASSWORD not in text


# --- through seetact: approve, ban, undo -----------------------------------------------------


@pytest.fixture
def seetact(ingest_settings: Callable[..., Settings], tmp_path: Path) -> Iterator[TestClient]:
    from teufelsberg.app import create_app

    from .test_ai_triage import KEY

    key = tmp_path / "mistral.key"
    key.write_text(KEY + "\n", encoding="utf-8")
    doc = ingest_settings().model_dump()
    doc["ai"] = {
        "connections": [
            {"name": "mistral", "preset": "mistral", "monthly_tokens": 10_000_000, "key_file": key}
        ]
    }
    app = create_app(Settings.model_validate(doc))
    with TestClient(app, client=("198.51.100.5", 1)) as c:
        yield c


def test_approve_ban_and_undo_through_seetact(seetact: TestClient, lapi: Lapi) -> None:
    from .test_actions import _approve, _execution, _quiet, _run

    with nullcontext(seetact) as c:
        _quiet(c)
        login(c)
        c.headers.update(csrf_header(c))
        r = c.post(
            "/api/v1/actuators",
            json={
                "name": "lapi",
                "plugin": "crowdsec",
                "site": "default",
                "options": {"lapi_url": "http://lapi.example:8080"},
            },
        )
        assert r.status_code == 201, r.text
        r = c.put("/api/v1/actuators/lapi/credentials/password_file", json={"value": PASSWORD})
        assert c.post("/api/v1/actuators/lapi/check").json() == {"ok": True, "code": None}
        page = c.get("/settings/response").text
        assert "cscli machines add seetact --password" in page
        assert PASSWORD not in page
        c.patch("/api/v1/actuators/lapi", json={"revision": r.json()["revision"], "enabled": True})
        _approve(c, duration_hours=1)
        _run(c)
        row = _execution(c)
        assert (row.state, row.external_ref) == ("succeeded", "101")
        (decision,) = lapi.decisions.values()
        assert (decision["duration"], decision["type"]) == ("1h0m0s", "ban")
        assert c.post(f"/api/v1/executions/{row.id}/undo").json()["state"] == "reverted"
        assert lapi.decisions == {}
