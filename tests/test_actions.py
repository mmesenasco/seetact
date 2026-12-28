"""Approved actions carried out (ADR 0007, 0072, point 5), with a fake actuator.

An approval runs the action when the site has an enabled actuator for it; seetact keeps
the timer and undoes it; the kill switch stops new executions; caps hold what is over
them; a dry run touches nothing; the target is checked again before it runs; a restart
neither loses an undo nor runs an action twice. No value enters the evidence, and
nothing changes the level.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar

import pytest
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import ActionExecution, ActionProposal, AuditEntry, Case
from teufelsberg.plugins.actuators import (
    ActionLimits,
    ActionRequest,
    ActionResult,
    ActuatorContext,
    ActuatorError,
    ActuatorPlugin,
    CheckResult,
    register_actuator,
    unregister_actuator,
)
from teufelsberg.plugins.api import FileRef

from .conftest import csrf_header, login
from .ingest_support import QuietAiClient, call, runtime_of
from .test_ai_response import Models, _go, proposal
from .test_ai_triage import KEY, SCANNER, step

PASSWORD = "lapi-password-never-shown-0123456789"
CALLS: list[tuple[str, ActionRequest, str | None]] = []
FAIL: dict[str, ActuatorError | None] = {"execute": None, "undo": None}


class FakeOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(default="http://lapi.example:8080", title="Address")
    password_file: FileRef = Field(title="Password")
    timeout_s: float = Field(
        default=10, ge=1, le=60, title="Wait at most", description="How long to wait, in seconds."
    )


class FakeActuator(ActuatorPlugin):
    name: ClassVar[str] = "fake"
    title: ClassVar[str] = "Fake responder"
    actions: ClassVar[dict[str, ActionLimits]] = {
        "block_address": ActionLimits(4 * 3600, 24 * 3600),
        "block_network": ActionLimits(4 * 3600, 24 * 3600),
    }
    options_model: ClassVar[type[BaseModel]] = FakeOptions

    async def execute(self, ctx: ActuatorContext, request: ActionRequest) -> ActionResult:
        assert ctx.secret("password_file") == PASSWORD
        CALLS.append(("execute", request, None))
        if FAIL["execute"] is not None:
            raise FAIL["execute"]
        return ActionResult(ref=f"decision-{len(CALLS)}")

    async def undo(self, ctx: ActuatorContext, request: ActionRequest, ref: str | None) -> None:
        CALLS.append(("undo", request, ref))
        if FAIL["undo"] is not None:
            raise FAIL["undo"]

    async def check(self, ctx: ActuatorContext) -> CheckResult:
        ok = ctx.secret("password_file") == PASSWORD
        return CheckResult(ok=ok, code=None if ok else "unauthorized")


def install_fake() -> Iterator[None]:
    """The fake responder registered for one test (shared with other test modules)."""
    register_actuator("fake", FakeActuator)
    CALLS.clear()
    FAIL.update(execute=None, undo=None)
    yield
    unregister_actuator("fake")


def client_factory(
    ingest_settings: Callable[..., Settings], tmp_path: Path
) -> Callable[..., TestClient]:
    """Clients with an AI connection and the given ``response`` settings."""
    key = tmp_path / "mistral.key"
    key.write_text(KEY + "\n", encoding="utf-8")

    def _make(**response: Any) -> TestClient:
        doc = ingest_settings().model_dump()
        doc["ai"] = {
            "connections": [
                {
                    "name": "mistral",
                    "preset": "mistral",
                    "monthly_tokens": 10_000_000,
                    "key_file": key,
                }
            ]
        }
        doc["response"] = response
        return QuietAiClient(create_app(Settings.model_validate(doc)), client=("198.51.100.5", 1))

    return _make


@pytest.fixture(autouse=True)
def fake_actuator() -> Iterator[None]:
    yield from install_fake()


@pytest.fixture
def make_client(
    ingest_settings: Callable[..., Settings], tmp_path: Path
) -> Callable[..., TestClient]:
    return client_factory(ingest_settings, tmp_path)


def _quiet(c: TestClient) -> TestClient:
    """The server's own pass of the actions stopped: each test runs ``step`` itself."""
    for task in runtime_of(c).background:
        if task.get_name() == "actions":
            task.cancel()
    return c


@pytest.fixture
def client(make_client: Callable[..., TestClient]) -> Iterator[TestClient]:
    with make_client() as c:
        yield _quiet(c)


def _admin(c: TestClient) -> None:
    login(c)
    c.headers.update(csrf_header(c))


def _responder(c: TestClient, *, dry_run: bool = False, enable: bool = True) -> dict[str, Any]:
    _admin(c)
    r = c.post(
        "/api/v1/actuators",
        json={"name": "lapi", "plugin": "fake", "site": "default", "dry_run": dry_run},
    )
    assert r.status_code == 201, r.text
    r = c.put("/api/v1/actuators/lapi/credentials/password_file", json={"value": PASSWORD})
    assert r.status_code == 200, r.text
    if enable:
        r = c.patch(
            "/api/v1/actuators/lapi", json={"revision": r.json()["revision"], "enabled": True}
        )
        assert r.status_code == 200, r.text
    return r.json()  # type: ignore[no-any-return]


def _approve(
    c: TestClient, models: Models | None = None, **body: Any
) -> tuple[Case, ActionProposal]:
    case = _go(c, models or Models(proposal("block_address")))
    (p,) = _rows(c, ActionProposal)
    r = c.post(f"/api/v1/proposals/{p.id}/decision", json={"decision": "approve", **body})
    assert r.status_code == 200, r.text
    return case, p


def _rows(c: TestClient, model: Any, *where: Any) -> list[Any]:
    async def go() -> list[Any]:
        async with runtime_of(c).sessionmaker() as s:
            return list(await s.scalars(select(model).where(*where)))

    return call(c, go)  # type: ignore[no-any-return]


def _run(c: TestClient, at: datetime | None = None) -> int:
    ex = runtime_of(c).executor
    assert ex is not None
    return call(c, lambda: ex.step(at))  # type: ignore[no-any-return]


def _execution(c: TestClient) -> ActionExecution:
    (row,) = _rows(c, ActionExecution)
    return row  # type: ignore[no-any-return]


def _audit(c: TestClient, prefix: str) -> list[AuditEntry]:
    rows = _rows(c, AuditEntry, AuditEntry.action.startswith(prefix))
    return sorted(rows, key=lambda e: e.seq)


# --- running and undoing ----------------------------------------------------------------------


def test_an_approval_runs_the_action_once_and_seetact_undoes_it(client: TestClient) -> None:
    _responder(client)
    case, p = _approve(client)
    row = _execution(client)
    assert (row.state, row.actuator, row.scope, row.duration_s) == (
        "queued",
        "lapi",
        "ip",
        4 * 3600,
    )
    _run(client)
    row = _execution(client)
    assert row.state == "succeeded"
    assert row.external_ref == "decision-1"
    ((kind, req, _ref),) = CALLS
    assert (kind, req.action, req.scope, req.value, req.key) == (
        "execute",
        "block_address",
        "ip",
        SCANNER,
        p.id,
    )
    _run(client)  # again: nothing runs twice
    assert len(CALLS) == 1
    page = client.get(f"/cases/{case.id}").text
    assert "In place by lapi for 4 hours" in page
    assert "Undo now" in page
    # the timer: at the end of its time seetact undoes it
    _run(client, datetime.now(UTC) + timedelta(hours=4, minutes=1))
    row = _execution(client)
    assert row.state == "reverted"
    assert CALLS[-1][0] == "undo"
    assert CALLS[-1][2] == "decision-1"
    entries = [e.action for e in _audit(client, "action.")]
    assert entries == ["action.executing", "action.succeeded", "action.reverted"]
    assert _audit(client, "action.reverted")[0].details["by"] == "expiry"
    for e in _audit(client, "action.") + _audit(client, "proposal.approved"):
        assert SCANNER not in json.dumps(e.details)
    (approved,) = _audit(client, "proposal.approved")
    assert approved.details["execution"] == row.id


def test_the_approver_chooses_the_duration_within_the_maximum(client: TestClient) -> None:
    _responder(client)
    case = _go(client, Models(proposal("block_address")))
    (p,) = _rows(client, ActionProposal)
    shown = client.get(f"/api/v1/cases/{case.id}").json()["proposals"][0]
    assert shown["durations_s"] == [3600, 4 * 3600, 12 * 3600, 24 * 3600]
    assert shown["duration_default_s"] == 4 * 3600
    too_long = client.post(
        f"/api/v1/proposals/{p.id}/decision", json={"decision": "approve", "duration_hours": 48}
    )
    assert too_long.status_code == 422
    assert _rows(client, ActionExecution) == []
    (p,) = _rows(client, ActionProposal)
    assert p.state == "proposed"  # nothing was recorded
    ok = client.post(
        f"/api/v1/proposals/{p.id}/decision", json={"decision": "approve", "duration_hours": 12}
    )
    assert ok.status_code == 200
    assert _execution(client).duration_s == 12 * 3600


def test_the_page_offers_the_duration_and_undo(client: TestClient) -> None:
    _responder(client)
    case = _go(client, Models(proposal("block_address")))
    page = client.get(f"/cases/{case.id}").text
    assert 'name="duration_s"' in page
    assert 'name="decision" value="approve"' in page  # a responder carries it out
    assert 'name="decision" value="done"' not in page
    assert "for 4 hours" in page
    (p,) = _rows(client, ActionProposal)
    token = client.headers["X-CSRF-Token"]
    r = client.post(
        f"/cases/{case.id}/proposals/{p.id}/decide",
        data={"csrf_token": token, "decision": "approve", "duration_s": "3600"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert _execution(client).duration_s == 3600
    _run(client)
    row = _execution(client)
    r = client.post(
        f"/cases/{case.id}/executions/{row.id}/undo",
        data={"csrf_token": token},
        follow_redirects=False,
    )
    assert r.status_code == 303
    row = _execution(client)
    assert row.state == "reverted"
    assert row.reverted_by is not None
    assert "Undone" in client.get(f"/cases/{case.id}").text


def test_undo_now_by_api(client: TestClient) -> None:
    _responder(client)
    _approve(client)
    _run(client)
    row = _execution(client)
    r = client.post(f"/api/v1/executions/{row.id}/undo")
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "reverted"
    assert client.post(f"/api/v1/executions/{row.id}/undo").status_code == 409
    (entry,) = _audit(client, "action.reverted")
    assert entry.actor_type == "user"


def test_without_an_actuator_an_approval_is_recorded_only(client: TestClient) -> None:
    _responder(client, enable=False)
    case, _p = _approve(client)
    assert _rows(client, ActionExecution) == []
    page = client.get(f"/cases/{case.id}").text
    assert "Nothing is done: no responder is connected." in page


def test_a_failure_is_failed_never_done(client: TestClient) -> None:
    _responder(client)
    FAIL["execute"] = ActuatorError("allowlisted by CrowdSec", code="allowlisted")
    case, _p = _approve(client)
    _run(client)
    row = _execution(client)
    assert (row.state, row.reason, row.undo_at) == ("failed", "allowlisted", None)
    assert "allowlisted by" not in json.dumps([e.details for e in _audit(client, "action.")])
    assert "failed: it did not happen" in client.get(f"/cases/{case.id}").text


def test_an_undo_that_fails_is_tried_again_then_reported(client: TestClient) -> None:
    _responder(client)
    _approve(client)
    _run(client)
    FAIL["undo"] = ActuatorError("unreachable", code="unreachable")
    at = datetime.now(UTC) + timedelta(hours=5)
    for i in range(5):
        _run(client, at + timedelta(minutes=6 * i))
    row = _execution(client)
    assert (row.state, row.reason, row.undo_attempts) == ("undo_failed", "unreachable", 5)
    assert [e.action for e in _audit(client, "action.undo_failed")] == ["action.undo_failed"]


def test_the_target_is_checked_again_before_it_runs(client: TestClient) -> None:
    """An address that became one of the site's own after the approval is never acted on."""
    _responder(client)
    _approve(client)
    rt = runtime_of(client)
    original = rt.ingest.indicators.is_own
    rt.ingest.indicators.is_own = lambda site, ip: ip == SCANNER or original(site, ip)  # type: ignore[method-assign]
    _run(client)
    row = _execution(client)
    assert (row.state, row.reason) == ("failed", "own_address")
    assert CALLS == []


def test_a_network_action_acts_on_the_range(client: TestClient) -> None:
    _responder(client)
    _approve(client, Models(proposal("block_address")))

    # the scope follows the action: a network block runs on its /24
    async def as_network() -> None:
        async with runtime_of(client).sessionmaker.begin() as s:
            row = (await s.scalars(select(ActionExecution))).one()
            row.action, row.scope = "block_network", "range"

    call(client, as_network)
    _run(client)
    ((_kind, req, _ref),) = CALLS
    assert (req.scope, req.value) == ("range", "203.0.113.0/24")


# --- the kill switch, caps and dry run --------------------------------------------------------


def test_the_kill_switch_holds_then_releases_while_the_proposal_is_valid(
    client: TestClient,
) -> None:
    _responder(client)
    assert client.put("/api/v1/actions/switch", json={"on": False}).json() == {"on": False}
    case, _p = _approve(client)
    _run(client)
    _run(client)
    row = _execution(client)
    assert (row.state, row.reason) == ("held", "switch_off")
    assert CALLS == []
    assert len(_audit(client, "action.held")) == 1  # once, not at every pass
    page = client.get(f"/cases/{case.id}").text
    assert "The kill switch is off" in page
    client.put("/api/v1/actions/switch", json={"on": True})
    _run(client)
    _run(client)
    assert _execution(client).state == "succeeded"
    (on, off) = sorted(_audit(client, "actions.switch_changed"), key=lambda e: e.seq, reverse=True)
    assert (off.details["on"], on.details["on"]) == (False, True)


def test_a_held_action_past_its_proposal_expires(client: TestClient) -> None:
    _responder(client)
    client.put("/api/v1/actions/switch", json={"on": False})
    _approve(client)
    _run(client)
    client.put("/api/v1/actions/switch", json={"on": True})
    _run(client, datetime.now(UTC) + timedelta(hours=25))
    assert _execution(client).state == "expired"
    assert CALLS == []


def test_the_switch_never_blocks_an_undo(client: TestClient) -> None:
    _responder(client)
    _approve(client)
    _run(client)
    client.put("/api/v1/actions/switch", json={"on": False})
    _run(client, datetime.now(UTC) + timedelta(hours=5))
    assert _execution(client).state == "reverted"


def test_only_an_admin_of_all_sites_turns_the_switch(client: TestClient) -> None:
    _admin(client)
    viewer = client.post("/api/v1/tokens", json={"name": "v", "scopes": ["read"]}).json()["token"]
    headers = {"Authorization": f"Bearer {viewer}"}
    assert client.get("/api/v1/actions/switch", headers=headers).json() == {"on": True}
    r = client.put("/api/v1/actions/switch", json={"on": False}, headers=headers)
    assert r.status_code == 403


def test_caps_hold_what_is_over_them(make_client: Callable[..., TestClient]) -> None:
    with make_client(max_per_site_hour=1) as c:
        _quiet(c)
        _responder(c)
        _approve(c, Models(proposal("block_address")))
        _run(c)
        assert _execution(c).state == "succeeded"

        async def another() -> None:  # a second approved execution in the same hour
            async with runtime_of(c).sessionmaker.begin() as s:
                first = (await s.scalars(select(ActionExecution))).one()
                p = await s.get(ActionProposal, first.proposal_id)
                assert p is not None
                twin = ActionProposal(
                    case_id=p.case_id,
                    site_id=p.site_id,
                    response_id=p.response_id,
                    episode=p.episode,
                    action=p.action,
                    target_alias=p.target_alias,
                    target_ref=p.target_ref,
                    reason=p.reason,
                    state="approved",
                    expires_at=p.expires_at,
                )
                s.add(twin)
                await s.flush()
                s.add(
                    ActionExecution(
                        site_id=p.site_id,
                        case_id=p.case_id,
                        proposal_id=twin.id,
                        action=p.action,
                        scope="ip",
                        actuator="lapi",
                        target_ref=p.target_ref,
                        duration_s=3600,
                        state="queued",
                    )
                )

        call(c, another)
        _run(c)
        held = [r for r in _rows(c, ActionExecution) if r.state == "held"]
        assert [r.reason for r in held] == ["site_cap"]
        assert len([k for k, *_ in CALLS if k == "execute"]) == 1
        # an hour later the cap has room again
        _run(c, datetime.now(UTC) + timedelta(hours=1, minutes=1))
        _run(c, datetime.now(UTC) + timedelta(hours=1, minutes=2))
        states = sorted(r.state for r in _rows(c, ActionExecution))
        assert "held" not in states


def test_a_dry_run_records_and_touches_nothing(client: TestClient) -> None:
    _responder(client, dry_run=True)
    case, _p = _approve(client)
    _run(client)
    row = _execution(client)
    assert (row.state, row.dry_run) == ("succeeded", True)
    assert CALLS == []
    assert "Dry run by lapi: nothing was changed." in client.get(f"/cases/{case.id}").text
    _run(client, datetime.now(UTC) + timedelta(hours=5))
    assert _execution(client).state == "reverted"
    assert CALLS == []


# --- restarts ---------------------------------------------------------------------------------


def test_a_restart_resumes_without_running_twice(client: TestClient) -> None:
    _responder(client)
    _approve(client)

    async def interrupted() -> None:
        async with runtime_of(client).sessionmaker.begin() as s:
            row = (await s.scalars(select(ActionExecution))).one()
            row.state = "executing"

    call(client, interrupted)
    ex = runtime_of(client).executor
    assert ex is not None
    assert call(client, ex.recover) == 1
    _run(client)
    row = _execution(client)
    assert row.state == "succeeded"
    ((_kind, req, _ref),) = CALLS
    assert req.key == row.proposal_id  # the same key: the system sees one action


def test_an_undo_cut_short_is_due_again(client: TestClient) -> None:
    _responder(client)
    _approve(client)
    _run(client)

    async def interrupted() -> None:
        async with runtime_of(client).sessionmaker.begin() as s:
            row = (await s.scalars(select(ActionExecution))).one()
            row.state = "reverting"

    call(client, interrupted)
    ex = runtime_of(client).executor
    assert ex is not None
    call(client, ex.recover)
    _run(client)
    assert _execution(client).state == "reverted"


# --- managing actuators -----------------------------------------------------------------------


def test_an_actuator_starts_off_and_needs_its_credential(client: TestClient) -> None:
    _admin(client)
    r = client.post(
        "/api/v1/actuators",
        json={"name": "lapi", "plugin": "fake", "site": "default", "enabled": True},
    )
    assert r.status_code == 422  # never created on
    r = client.post("/api/v1/actuators", json={"name": "lapi", "plugin": "fake", "site": "default"})
    assert r.status_code == 201
    shown = r.json()
    assert shown["enabled"] is False
    assert shown["credentials"] == {"password_file": {"set": False, "changed_at": None}}
    r = client.patch(
        "/api/v1/actuators/lapi", json={"revision": shown["revision"], "enabled": True}
    )
    assert r.status_code == 409
    assert "credential" in r.text
    secret = client.post(
        "/api/v1/actuators",
        json={
            "name": "other",
            "plugin": "fake",
            "site": "default",
            "options": {"password_file": PASSWORD},
        },
    )
    assert secret.status_code == 422  # credentials never travel with the options
    client.put("/api/v1/actuators/lapi/credentials/password_file", json={"value": PASSWORD})
    listed = client.get("/api/v1/actuators").text
    assert PASSWORD not in listed
    assert client.post("/api/v1/actuators/lapi/check").json() == {"ok": True, "code": None}
    page = client.get("/settings/response").text
    assert "lapi" in page
    assert PASSWORD not in page
    assert [e.action for e in _audit(client, "actuator.")] == [
        "actuator.created",
        "actuator.credential_set",
    ]
    assert PASSWORD not in json.dumps([e.details for e in _audit(client, "actuator.")])


def test_removing_the_credential_turns_it_off(client: TestClient) -> None:
    _responder(client)
    r = client.delete("/api/v1/actuators/lapi/credentials/password_file")
    assert r.status_code == 204
    assert client.get("/api/v1/actuators/lapi").json()["enabled"] is False


def test_an_actuator_with_an_action_in_place_cannot_be_deleted(client: TestClient) -> None:
    rev = _responder(client)["revision"]
    _approve(client)
    _run(client)
    assert client.delete(f"/api/v1/actuators/lapi?revision={rev}").status_code == 409
    client.post(f"/api/v1/executions/{_execution(client).id}/undo")
    assert client.delete(f"/api/v1/actuators/lapi?revision={rev}").status_code == 204


def test_an_actuator_in_the_configuration_file(
    make_client: Callable[..., TestClient], tmp_path: Path
) -> None:
    secret = tmp_path / "lapi.password"
    secret.write_text(PASSWORD + "\n", encoding="utf-8")
    actuators = [
        {
            "name": "lapi",
            "plugin": "fake",
            "enabled": True,
            "options": {"password_file": str(secret)},
        }
    ]
    with make_client(actuators=actuators) as c:
        _quiet(c)
        _admin(c)
        shown = c.get("/api/v1/actuators/lapi").json()
        assert (shown["origin"], shown["usable"]) == ("config", True)
        assert str(secret) not in json.dumps(shown)
        r = c.patch("/api/v1/actuators/lapi", json={"revision": 0, "enabled": False})
        assert r.status_code == 409
        _approve(c)
        _run(c)
        assert _execution(c).state == "succeeded"


def test_the_settings_page_adds_and_enables(client: TestClient) -> None:
    _admin(client)
    token = client.headers["X-CSRF-Token"]
    page = client.get("/settings/response?plugin=fake").text
    assert 'name="opt_url"' in page
    assert 'name="opt_password_file"' not in page  # credentials are set apart
    r = client.post(
        "/settings/response/actuators",
        data={"csrf_token": token, "plugin": "fake", "name": "lapi", "site": "default"},
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    r = client.post(
        "/settings/response/actuators/lapi/credential",
        data={"csrf_token": token, "option": "password_file", "value": PASSWORD},
        follow_redirects=False,
    )
    assert r.status_code == 303
    rev = client.get("/api/v1/actuators/lapi").json()["revision"]
    r = client.post(
        "/settings/response/actuators/lapi/state",
        data={"csrf_token": token, "revision": str(rev), "enabled": "true"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert runtime_of(client).actuators.get("lapi").usable
    assert r.headers["location"] == "/settings/response?saved=lapi#responder-lapi"
    page = client.get(r.headers["location"]).text
    # the notice is in the responder's own block, not at the top of the page
    assert page.index('id="responder-lapi"') < page.index("Responder lapi saved.")
    r = client.post(
        "/settings/response/switch", data={"csrf_token": token, "on": "off"}, follow_redirects=False
    )
    assert r.status_code == 303
    assert r.headers["location"] == "/settings/response?saved=switch#switch"
    page = client.get(r.headers["location"]).text
    assert "Approved actions do not run" in page
    assert page.index('id="switch"') < page.index("Kill switch saved.")


def test_the_switch_from_the_command_line(client: TestClient) -> None:
    """The switch through the store the CLI uses; the server reads it at its next pass."""
    from teufelsberg.executions import set_switch, switch_on

    rt = runtime_of(client)
    assert call(client, lambda: set_switch(rt, False, "system", "cli")) is True
    assert call(client, lambda: switch_on(rt)) is False
    (entry,) = _audit(client, "actions.switch_changed")
    assert entry.actor_id == "cli"


# --- what does not change -------------------------------------------------------------------


def test_actions_never_change_the_level(client: TestClient) -> None:
    _responder(client)
    _approve(client)
    before = client.get("/api/v1/level?site=default").json()[0]["level"]
    _run(client)
    step(client)
    assert client.get("/api/v1/level?site=default").json()[0]["level"] == before


def test_ending_the_case_leaves_an_approved_action_alone(client: TestClient) -> None:
    """A person approved it: closing the case does not undo it; its timer still does."""
    _responder(client)
    case, _p = _approve(client)
    _run(client)
    r = client.post(
        f"/api/v1/cases/{case.id}/state",
        json={"state": "discarded", "outcome": "false_alarm", "reason": "Done."},
    )
    assert r.status_code == 200
    assert _execution(client).state == "succeeded"


def test_a_plugin_must_declare_catalogue_actions() -> None:
    class Wrong(FakeActuator):
        actions: ClassVar[dict[str, ActionLimits]] = {"nuke": ActionLimits(60, 60)}

    with pytest.raises(ValueError, match="not catalogue actions"):
        register_actuator("wrong", Wrong)

    class Internal(FakeActuator):
        actions: ClassVar[dict[str, ActionLimits]] = {"ask_person": ActionLimits(60, 60)}

    with pytest.raises(ValueError, match="seetact's own"):
        register_actuator("internal", Internal)


def test_the_model_reads_which_actions_seetact_carries_out(client: TestClient) -> None:
    _responder(client)
    models = Models(proposal("block_address"))
    _go(client, models)
    runs = {a["id"]: a["runs"] for a in models.inputs[0]["actions"]}
    assert (runs["block_address"], runs["block_network"]) == ("seetact", "seetact")
    assert (runs["revoke_sessions"], runs["ask_person"]) == ("person", "seetact")


def test_the_commands(
    tmp_path: Path,
    db_url: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import os

    import yaml

    from teufelsberg.__main__ import main

    from .conftest import VAULT_KEY

    for var in list(os.environ):
        if var.startswith(("TEUFELSBERG_", "SEETACT_")):
            monkeypatch.delenv(var)
    secret = tmp_path / "lapi.password"
    secret.write_text(PASSWORD + "\n", encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text(
        yaml.safe_dump(
            {
                "data_dir": str(tmp_path / "data"),
                "database": {"url": db_url},
                "response": {
                    "actuators": [
                        {
                            "name": "lapi",
                            "plugin": "fake",
                            "enabled": True,
                            "options": {"password_file": str(secret)},
                        }
                    ]
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("SEETACT_SECRETS__VAULT_KEY", VAULT_KEY)
    base = ["--config", str(config)]
    assert main([*base, "migrate"]) == 0
    capsys.readouterr()
    assert main([*base, "actuator", "list"]) == 0
    out = capsys.readouterr().out
    assert "lapi  fake  site default  config  enabled  actions: block_address, block_network" in out
    assert main([*base, "actuator", "check", "lapi"]) == 0
    assert "lapi: ok" in capsys.readouterr().out
    assert main([*base, "actions", "stop"]) == 0
    assert "stopped" in capsys.readouterr().out
    assert main([*base, "actions", "status"]) == 0
    assert "approved actions: stopped" in capsys.readouterr().out
    assert main([*base, "actions", "resume"]) == 0
    assert main([*base, "actions", "status"]) == 0
    assert "approved actions: run" in capsys.readouterr().out
    # a credential only through standard input, and only for a responder made at run time
    monkeypatch.setattr("sys.stdin", __import__("io").StringIO(PASSWORD))
    assert main([*base, "actuator", "credential", "set", "lapi", "password_file"]) == 1
    assert "configuration file" in capsys.readouterr().err


# --- the Response page after the first test with a real responder (16 December 2026) --------


def test_the_page_is_in_the_menu_and_says_when_seetact_acts(client: TestClient) -> None:
    _admin(client)
    page = client.get("/").text
    assert 'href="/settings/response"' in page  # in the sidebar, not only in Settings
    assert "Observe-only" in page
    _responder(client, dry_run=True)
    assert "Observe-only" in client.get("/").text  # a dry run changes nothing
    rev = client.get("/api/v1/actuators/lapi").json()["revision"]
    client.patch("/api/v1/actuators/lapi", json={"revision": rev, "dry_run": False})
    page = client.get("/").text
    assert "Observe-only" not in page
    assert "changes them only through actions a person approved or allowed in advance" in page


def test_the_page_shows_and_changes_the_settings(client: TestClient) -> None:
    _responder(client, dry_run=True)
    token = client.headers["X-CSRF-Token"]
    page = client.get("/settings/response").text
    assert "http://lapi.example:8080" in page  # the address is shown
    # a number says its unit and what it is for
    assert "10 seconds" in page
    assert "How long to wait, in seconds." in page
    assert "Dry run" in page
    assert "Leave dry run: act for real" in page
    form = client.get("/settings/response?edit=lapi").text
    assert 'action="/settings/response/actuators/lapi/options"' in form
    rev = client.get("/api/v1/actuators/lapi").json()["revision"]
    r = client.post(
        "/settings/response/actuators/lapi/options",
        data={"csrf_token": token, "revision": str(rev), "opt_url": "http://192.0.2.18:8080"},
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    assert client.get("/api/v1/actuators/lapi").json()["options"]["url"] == "http://192.0.2.18:8080"
    (entry,) = [e for e in _audit(client, "actuator.changed") if "options" in e.details]
    assert entry.details["options"] == ["url"]


def test_the_page_names_the_credential_and_confirms_a_delete_in_place(
    client: TestClient,
) -> None:
    _responder(client, enable=False)
    page = client.get("/settings/response").text
    assert "Replace the Password" in page  # the option's title, never its key
    assert "of password_file" not in page  # the old label named the key
    assert ">password_file" not in page
    assert "Type the value itself, not a file name." in page
    page = client.get("/settings/response?delete=lapi").text
    block = page[page.index('id="responder-lapi"') : page.index("Add a responder")]
    assert "Delete the responder" in block  # next to the responder, not at the bottom


def test_a_taken_name_is_said_next_to_the_form(client: TestClient) -> None:
    _responder(client, enable=False)
    token = client.headers["X-CSRF-Token"]
    r = client.post(
        "/settings/response/actuators",
        data={"csrf_token": token, "plugin": "fake", "name": "lapi", "site": "default"},
    )
    assert r.status_code == 409
    form = r.text[r.text.index("Add a responder") :]
    assert "A responder named lapi exists already" in form
    assert 'value="lapi"' in form  # still filled in


def test_a_new_responder_starts_in_dry_run(client: TestClient) -> None:
    _admin(client)
    page = client.get("/settings/response?plugin=fake").text
    assert 'name="dry_run" checked' in page


@pytest.mark.parametrize(
    ("message", "code"),
    [
        ("[Errno -2] Name or service not known", "dns_failed"),
        ("[Errno 111] Connection refused", "connection_refused"),
        ("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed", "tls_failed"),
        ("[Errno 113] No route to host", "no_route"),
        ("something else", "unreachable"),
    ],
)
def test_the_cause_of_an_unreachable_system(message: str, code: str) -> None:
    from teufelsberg.plugins.actuators import unreachable_code

    exc = RuntimeError("connect failed")
    exc.__cause__ = OSError(message)  # as httpx chains the socket's error
    assert unreachable_code(exc) == code


def test_arming_a_responder_is_marked_for_the_signal(client: TestClient) -> None:
    """Enabled for real, or its dry run turned off while enabled: ``armed`` in the audit,
    which makes an event about seetact (ADR 0065, amended 2026-12-16)."""
    shown = _responder(client, dry_run=True)
    r = client.patch(
        "/api/v1/actuators/lapi", json={"revision": shown["revision"], "dry_run": False}
    )
    assert r.status_code == 200, r.text
    r = client.patch(
        "/api/v1/actuators/lapi", json={"revision": r.json()["revision"], "dry_run": True}
    )
    assert r.status_code == 200, r.text
    changes = [e.details for e in _audit(client, "actuator.changed")]
    assert [(d.get("enabled"), d.get("dry_run"), d["armed"]) for d in changes] == [
        (True, None, False),  # enabled in dry run: nothing changes on the system yet
        (None, False, True),
        (None, True, False),
    ]
