# ruff: noqa: F811  (fixtures imported from test_ai_triage)
"""The AI role ``response`` (ADR 0071, 0072): proposals for a case, checked by code,
decided by a person, and nothing run.

The model names an action from the catalogue and a target by its alias. Code resolves
the alias and checks the target; a refused proposal is kept with its reason. A person
approves or rejects: the decision is recorded and audited, with the target as a vault
token. No proposal changes the level.
"""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx2 as httpx
import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg import actions
from teufelsberg.ai.response import ResponseAnswer
from teufelsberg.db.models import ActionProposal, AiTriage, AuditEntry, Case, CaseTask

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of
from .test_ai_triage import (  # noqa: F401 (client and make_triage_client are fixtures)
    SCANNER,
    _ready,
    answer,
    canary_hit,
    client,
    drain,
    make_triage_client,
    step,
)

DECOY = "192.0.2.10"  # inside the site's networks
SECOND_MODEL = "mistral-small-2603"  # the validator's


def proposal(action: str, target: str | None = "ip-1", **kw: Any) -> dict[str, Any]:
    return {
        "action": action,
        "target": target,
        "reason": kw.pop("reason", "Stop the scanner reaching the NAS."),
        "relies_on": kw.pop("relies_on", ["e1"]),
        "guide_step": kw.pop("guide_step", None),
    }


class Models:
    """A fake endpoint that answers each role in its own way: the triage with an
    intrusion attempt, the investigation with nothing valid (so it fails), the response
    with the proposals given."""

    def __init__(self, *proposals: dict[str, Any], summary: str = "Block the scanner.") -> None:
        self.response: dict[str, Any] = {"summary": summary, "proposals": list(proposals)}
        self.inputs: list[dict[str, Any]] = []
        # the validator's model answers the response prompt with these, if set
        self.second: dict[str, Any] | str | None = None
        self.second_inputs: list[dict[str, Any]] = []
        # the role verify, and the validator on it (ADR 0071, point 5)
        self.verify: dict[str, Any] | str = {
            "verdict": "fixed",
            "summary": "Nothing came back after the ban.",
            "relies_on": ["target", "sources"],
        }
        self.verify_second: dict[str, Any] | str | None = None
        self.verify_inputs: list[dict[str, Any]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "mistral-large-2512"}]})
        body = json.loads(request.content)
        system = body["messages"][0]["content"]
        if "Say whether the problem is still there" in system:
            text = body["messages"][1]["content"]  # the data; a retry adds a message
            self.verify_inputs.append(json.loads(text[text.index("{") :]))
            second = body["model"] == SECOND_MODEL and self.verify_second is not None
            content: Any = self.verify_second if second else self.verify
        elif "Propose what to do now" in system and body["model"] == SECOND_MODEL:
            text = body["messages"][1]["content"]  # the data; a retry adds a message
            self.second_inputs.append(json.loads(text[text.index("{") :]))
            content = self.second
        elif "Propose what to do now" in system:
            text = body["messages"][1]["content"]  # the data; a retry adds a message
            self.inputs.append(json.loads(text[text.index("{") :]))
            content = self.response
        elif "rounds" in system and "checks" in system and "report" in system:
            content = "not json"  # the investigation fails: the response follows the triage
        else:
            content = answer()
        return httpx.Response(
            200,
            json={
                "id": "c",
                "model": "mistral-large-2512",
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": content if isinstance(content, str) else json.dumps(content),
                        }
                    }
                ],
                "usage": {"prompt_tokens": 100, "completion_tokens": 50},
            },
        )


def _go(c: TestClient, models: Models, actor: str = SCANNER) -> Case:
    """A rise, its triage, the investigation that fails, then the proposals."""
    _ready(c)
    runtime_of(c).ai_store.transport = httpx.MockTransport(models)
    canary_hit(c, actor=actor)
    step(c)
    drain(c)  # the triage; the investigation is queued
    rt = runtime_of(c)
    call(c, lambda: rt.investigator.drain())
    co = rt.coordinator
    assert co is not None
    call(c, co.sweep)  # the investigation did not run: proposals on the triage
    drain(c)  # the response runs in the triage worker's loop

    async def responder() -> None:
        assert rt.responder is not None
        await rt.responder.drain()

    call(c, responder)
    (case,) = _rows(c, Case)
    return case


def _rows(c: TestClient, model: Any, *where: Any) -> list[Any]:
    async def go() -> list[Any]:
        async with runtime_of(c).sessionmaker() as s:
            return list(await s.scalars(select(model).where(*where)))

    return call(c, go)  # type: ignore[no-any-return]


def _proposals(c: TestClient) -> list[ActionProposal]:
    rows = _rows(c, ActionProposal)
    return sorted(rows, key=lambda p: p.created_at)


def test_proposals_after_an_intrusion_hypothesis(client: TestClient) -> None:
    models = Models(proposal("block_address"))
    case = _go(client, models)
    kinds = [t.kind for t in _rows(client, CaseTask)]
    assert kinds.count("response") == 1
    (p,) = _proposals(client)
    assert (p.action, p.state, p.target_alias, p.executable) == (
        "block_address",
        "proposed",
        "ip-1",
        False,
    )
    assert p.target_ref is not None
    assert SCANNER not in p.target_ref
    # the model read the episode with aliases, the assessment and the catalogue
    sent = models.inputs[0]
    assert sent["assessment"]["hypothesis"] == "intrusion_attempt"
    assert {a["id"] for a in sent["actions"]} == set(actions.CATALOGUE)
    assert SCANNER not in json.dumps(sent)
    page = client.get(f"/cases/{case.id}").text
    assert "Block the address" in page
    assert SCANNER in page  # the person sees the value
    assert "Nothing is done: no responder is connected." in page
    assert "AI-generated, may be wrong" in page


@pytest.mark.parametrize(
    ("given", "reason"),
    [
        (proposal("block_address", "other-1"), "wrong_kind"),  # the decoy's name
        (proposal("block_network"), "no_neighbours"),
        (proposal("block_address", "ip-9"), "unknown_alias"),
        (proposal("revoke_sessions"), "wrong_kind"),
        (proposal("block_address", "account-1"), "wrong_kind"),
        (proposal("quarantine_host"), "wrong_kind"),  # the scanner is not a device of ours
        (proposal("block_address", None), "no_target"),
    ],
)
def test_targets_are_checked_by_code(
    client: TestClient, given: dict[str, Any], reason: str
) -> None:
    _go(client, Models(given))
    (p,) = _proposals(client)
    assert (p.state, p.refused) == ("refused", reason)
    assert reason in actions.REASONS


def test_an_account_action_on_an_account(client: TestClient) -> None:
    case = _go(client, Models(proposal("revoke_sessions", "account-1")))
    (p,) = _proposals(client)
    assert (p.state, p.target_alias) == ("proposed", "account-1")
    page = client.get(f"/cases/{case.id}").text
    assert "account-1" in page
    assert ">root<" not in page  # an account is shown by its alias (ADR 0034)


@pytest.mark.parametrize(
    ("action", "value", "facts", "inventory", "reason"),
    [
        ("block_address", DECOY, None, False, "internal"),
        ("watch_address", DECOY, None, False, "internal"),
        ("block_address", "198.51.100.200", None, False, "protected"),
        ("block_address", "203.0.113.250", None, False, "own_address"),
        ("quarantine_host", DECOY, None, False, "not_in_inventory"),
        ("quarantine_host", DECOY, {"criticality": "critical"}, True, "critical"),
        ("quarantine_host", "192.0.2.77", None, True, "critical"),  # an OT network
        ("quarantine_host", DECOY, {"criticality": "normal", "zone": "internal"}, True, None),
        ("block_address", SCANNER, None, False, None),
    ],
)
def test_the_target_checks(
    make_triage_client: Any,
    action: str,
    value: str,
    facts: dict[str, Any] | None,
    inventory: bool,
    reason: str | None,
) -> None:
    from teufelsberg.db.models import Asset

    with make_triage_client() as c:
        rt = runtime_of(c)
        site = rt.settings.sites[0]
        site.protected_ranges.append(ipaddress.ip_network("198.51.100.192/26"))
        site.ot_networks.append(ipaddress.ip_network("192.0.2.64/26"))
        site_id = rt.site_ids["default"]
        rt.ingest.indicators.set_own(site_id, (ipaddress.ip_network("203.0.113.250/32"),))
        if inventory:

            async def add() -> None:
                async with rt.sessionmaker.begin() as s:
                    s.add(Asset(site_id=site_id, ip=value))

            call(c, add)
        spec = actions.CATALOGUE[action]
        found = call(c, lambda: actions.check_target(rt, site_id, spec, "ip-1", value, facts=facts))
        assert found == reason


def test_actions_without_a_target_pass(client: TestClient) -> None:
    _go(client, Models(proposal("ask_person", None), proposal("egress_stop", None)))
    assert [(p.action, p.state) for p in _proposals(client)] == [
        ("ask_person", "proposed"),
        ("egress_stop", "proposed"),
    ]


def test_a_cdn_address_is_never_a_target(client: TestClient, tmp_path: Any) -> None:
    from teufelsberg.proxy_ranges import ProxyRanges, checked

    proxies = ProxyRanges(tmp_path, only_global=False)
    proxies.ranges["cloudflare"] = checked(["203.0.113.0/24"], False)
    runtime_of(client).proxies = proxies
    _go(client, Models(proposal("block_address")))
    (p,) = _proposals(client)
    assert p.refused == "cdn"


def test_answers_with_links_or_unknown_references_are_dropped(client: TestClient) -> None:
    _go(
        client,
        Models(proposal("block_address", reason="See https://example.org/how-to")),
    )
    assert _proposals(client) == []
    (row,) = _rows(client, AiTriage, AiTriage.role == "response")
    assert (row.status, row.reason) == ("failed", "link")


def test_at_most_three_proposals() -> None:
    with pytest.raises(ValueError, match="proposals"):
        ResponseAnswer.model_validate(
            {"summary": "x", "proposals": [proposal("ask_person", None)] * 4}
        )


def test_approving_records_and_runs_nothing(client: TestClient) -> None:
    _go(client, Models(proposal("block_address")))
    (p,) = _proposals(client)
    r = client.post(f"/api/v1/proposals/{p.id}/decision", json={"decision": "approve"})
    assert r.status_code == 200, r.text
    (shown,) = r.json()["proposals"]
    assert (shown["state"], shown["decided_by"]) == ("approved", "admin")
    # decided once
    again = client.post(f"/api/v1/proposals/{p.id}/decision", json={"decision": "reject"})
    assert again.status_code == 409
    (entry,) = _rows(client, AuditEntry, AuditEntry.action == "proposal.approved")
    assert entry.details["execution"] is None  # no responder: nothing runs
    assert SCANNER not in json.dumps(entry.details)


def test_rejecting_with_a_reason(client: TestClient) -> None:
    case = _go(client, Models(proposal("block_address")))
    (p,) = _proposals(client)
    r = client.post(
        f"/cases/{case.id}/proposals/{p.id}/decide",
        data={
            "csrf_token": client.headers["X-CSRF-Token"],
            "decision": "reject",
            "reason": "Mario's test",
        },
        follow_redirects=False,
    )
    assert r.status_code == 303
    (p,) = _proposals(client)
    assert (p.state, p.decision_reason) == ("rejected", "Mario's test")
    (entry,) = _rows(client, AuditEntry, AuditEntry.action == "proposal.rejected")
    assert "Mario" not in json.dumps(entry.details)


def test_never_approve_blocking_yourself(client: TestClient) -> None:
    me = "198.51.100.5"  # the test client's address
    _go(client, Models(proposal("block_address")), actor=me)
    (p,) = _proposals(client)
    assert p.state == "proposed"
    r = client.post(f"/api/v1/proposals/{p.id}/decision", json={"decision": "approve"})
    assert r.status_code == 409
    assert "connected from" in r.json()["detail"]


def test_proposals_expire(client: TestClient) -> None:
    _go(client, Models(proposal("block_address")))
    (p,) = _proposals(client)
    co = runtime_of(client).coordinator
    assert co is not None
    assert call(client, lambda: co.expire(datetime.now(UTC) + timedelta(hours=25))) == 1
    (p,) = _proposals(client)
    assert p.state == "expired"
    r = client.post(f"/api/v1/proposals/{p.id}/decision", json={"decision": "approve"})
    assert r.status_code == 409


def test_a_viewer_cannot_decide(client: TestClient) -> None:
    from teufelsberg.bootstrap import create_user

    _go(client, Models(proposal("block_address")))
    (p,) = _proposals(client)
    rt = runtime_of(client)
    call(
        client,
        lambda: create_user(rt.writer, "vera", "a long enough password 1", "viewer", False, "t"),
    )
    client.cookies.clear()
    client.headers.pop("X-CSRF-Token", None)
    login(client, "vera", "a long enough password 1")
    client.headers.update(csrf_header(client))
    r = client.post(f"/api/v1/proposals/{p.id}/decision", json={"decision": "approve"})
    assert r.status_code == 403


def test_proposals_never_change_the_level(client: TestClient) -> None:
    _go(client, Models(proposal("block_address"), proposal("egress_stop", None)))
    before = client.get("/api/v1/level?site=default").json()[0]["level"]
    (p, q) = _proposals(client)
    client.post(f"/api/v1/proposals/{p.id}/decision", json={"decision": "approve"})
    client.post(f"/api/v1/proposals/{q.id}/decision", json={"decision": "approve"})
    step(client)
    assert client.get("/api/v1/level?site=default").json()[0]["level"] == before


def test_one_response_per_assessment(client: TestClient) -> None:
    _go(client, Models(proposal("block_address")))
    co = runtime_of(client).coordinator
    assert co is not None
    call(client, co.sweep)
    assert [t.kind for t in _rows(client, CaseTask)].count("response") == 1


# --- the second key (ADR 0072, point 6) ----------------------------------------------------


def _with_validator(c: TestClient) -> None:
    login(c)
    c.headers.update(csrf_header(c))
    rev = c.get("/api/v1/ai/roles").json()["revision"]
    r = c.put(
        "/api/v1/ai/roles/validator",
        json={"models": [{"connection": "mistral", "model": SECOND_MODEL}], "revision": rev},
    )
    assert r.status_code == 200, r.text


def _second_rows(c: TestClient) -> list[AiTriage]:
    response = _rows(c, AiTriage, AiTriage.role == "response")
    assert len(response) == 1
    return _rows(c, AiTriage, AiTriage.validates_id == response[0].id)


def test_the_validator_agrees_blind(client: TestClient) -> None:
    _with_validator(client)
    models = Models(proposal("block_address"), proposal("ask_person", None))
    models.second = {"summary": "Block it.", "proposals": [proposal("block_address")]}
    case = _go(client, models)
    by_action = {p.action: p for p in _proposals(client)}
    assert by_action["block_address"].second_key == "agrees"
    assert by_action["ask_person"].second_key == "differs"
    (second,) = _second_rows(client)
    assert (second.role, second.status, second.verdict) == ("validator", "ok", "partly")
    assert by_action["block_address"].validator_id == second.id
    # blind: the validator read the same input, and never the role's answer
    assert models.second_inputs == models.inputs
    assert "Block the scanner." not in json.dumps(models.second_inputs)
    assert SCANNER not in json.dumps(models.second_inputs)
    page = client.get(f"/cases/{case.id}").text
    assert "second opinion agrees" in page
    assert "second opinion proposed otherwise" in page
    # the audit records the key and the validator behind each proposal
    created = _rows(client, AuditEntry, AuditEntry.action == "proposal.created")
    keys = sorted(e.details["second_key"] for e in created)
    assert keys == ["agrees", "differs"]
    assert {e.details["validator"] for e in created} == {second.id}


def test_the_validator_proposes_otherwise(client: TestClient) -> None:
    _with_validator(client)
    models = Models(proposal("block_address"))
    models.second = {"summary": "Nothing to do.", "proposals": []}
    _go(client, models)
    (p,) = _proposals(client)
    assert p.second_key == "differs"
    (second,) = _second_rows(client)
    assert second.verdict == "disagrees"
    # the validator's own proposals are never recorded as proposals
    assert len(_proposals(client)) == 1


def test_a_different_target_is_not_the_same_proposal(client: TestClient) -> None:
    _with_validator(client)
    models = Models(proposal("block_address"))
    models.second = {"summary": "Block.", "proposals": [proposal("block_address", "other-1")]}
    _go(client, models)
    (p,) = _proposals(client)
    assert p.second_key == "differs"


def test_without_a_validator_there_is_no_second_key(client: TestClient) -> None:
    case = _go(client, Models(proposal("block_address")))
    (p,) = _proposals(client)
    assert (p.second_key, p.validator_id) == ("unavailable", None)
    assert _second_rows(client) == []
    assert "no second opinion" in client.get(f"/cases/{case.id}").text


def test_a_failed_validator_gives_no_second_key(client: TestClient) -> None:
    _with_validator(client)
    models = Models(proposal("block_address"))
    models.second = "not json"
    _go(client, models)
    (p,) = _proposals(client)
    assert p.second_key == "unavailable"
    (second,) = _second_rows(client)
    assert (second.status, second.reason) == ("failed", "invalid_answer")
    assert p.validator_id == second.id


# --- the budget per role (ADR 0071) --------------------------------------------------------


def _spent(c: TestClient, role: str, tokens: int) -> None:
    """A row of the role this month, as if it had already used ``tokens``."""
    rt = runtime_of(c)

    async def go() -> None:
        async with rt.sessionmaker.begin() as s:
            s.add(
                AiTriage(
                    site_id=rt.site_ids["default"],
                    first_event_id="earlier",
                    event_ids=[],
                    trigger="auto",
                    role=role,
                    fingerprint={},
                    status="ok",
                    input_tokens=tokens,
                    output_tokens=0,
                    created_at=datetime.now(UTC),
                )
            )

    call(c, go)


def test_a_role_over_its_own_budget_asks_nobody(client: TestClient) -> None:
    login(client)
    client.headers.update(csrf_header(client))
    r = client.put("/api/v1/ai/roles/response/budget", json={"monthly_tokens": 5_000})
    assert r.status_code == 200, r.text
    assert r.json()["roles"]["response"]["monthly_tokens"] == 5_000
    _spent(client, "response", 5_000)
    models = Models(proposal("block_address"))
    _go(client, models)
    assert models.inputs == []
    (row,) = _rows(
        client, AiTriage, AiTriage.role == "response", AiTriage.first_event_id != "earlier"
    )
    assert (row.status, row.reason) == ("over_budget", "role_budget_exhausted")
    assert _proposals(client) == []
    budgets = client.get("/api/v1/ai/roles/budgets").json()["roles"]
    assert budgets["response"]["state"] == "exhausted"
    assert budgets["triage"]["monthly_tokens"] is None
    assert budgets["triage"]["tokens"] > 0  # the triage of this case


def test_the_validator_has_its_own_budget(client: TestClient) -> None:
    _with_validator(client)
    client.put("/api/v1/ai/roles/validator/budget", json={"monthly_tokens": 1_000})
    _spent(client, "validator", 1_000)
    models = Models(proposal("block_address"))
    models.second = {"summary": "Block it.", "proposals": [proposal("block_address")]}
    _go(client, models)
    (p,) = _proposals(client)
    assert p.second_key == "unavailable"
    (second,) = _second_rows(client)
    assert (second.status, second.reason) == ("over_budget", "role_budget_exhausted")
    assert models.second_inputs == []


def test_the_triage_role_budget(client: TestClient) -> None:
    _ready(client)
    client.put("/api/v1/ai/roles/triage/budget", json={"monthly_tokens": 2_000})
    _spent(client, "triage", 2_500)
    canary_hit(client)
    step(client)
    drain(client)
    rows = _rows(client, AiTriage, AiTriage.role == "triage", AiTriage.first_event_id != "earlier")
    assert [(r.status, r.reason) for r in rows] == [("over_budget", "role_budget_exhausted")]


@pytest.mark.parametrize(
    ("role", "body", "status"),
    [
        ("response", {"monthly_tokens": 10}, 422),
        ("response", {"monthly_tokens": 2_000_000_000}, 422),
        ("response", {"tokens": 5_000}, 422),
        ("nope", {"monthly_tokens": 5_000}, 404),
    ],
)
def test_role_budgets_are_checked(client: TestClient, role: str, body: Any, status: int) -> None:
    login(client)
    client.headers.update(csrf_header(client))
    assert client.put(f"/api/v1/ai/roles/{role}/budget", json=body).status_code == status


def test_a_role_budget_is_set_cleared_and_audited(client: TestClient) -> None:
    login(client)
    client.headers.update(csrf_header(client))
    client.put("/api/v1/ai/roles/investigation/budget", json={"monthly_tokens": 50_000})
    # unchanged: nothing recorded
    client.put("/api/v1/ai/roles/investigation/budget", json={"monthly_tokens": 50_000})
    r = client.put("/api/v1/ai/roles/investigation/budget", json={"monthly_tokens": None})
    assert r.json()["roles"]["investigation"]["monthly_tokens"] is None
    entries = _rows(client, AuditEntry, AuditEntry.action == "ai.role_budget_changed")
    assert [e.details["monthly_tokens"] for e in entries] == [50_000, None]
    # kept across a restart of the store
    rt = runtime_of(client)
    client.put("/api/v1/ai/roles/investigation/budget", json={"monthly_tokens": 60_000})
    call(client, rt.ai_store.load)
    assert rt.ai_store.role_budgets == {"investigation": 60_000}


def test_a_role_is_one_line_and_one_save(client: TestClient) -> None:
    """Settings > AI: each role folds into a line with its model and its use, and one
    Save keeps its models and its budget."""
    login(client)
    url = "/settings/ai/roles/response"
    page = client.get("/settings/ai").text
    assert page.count('<details class="role"') == 6
    assert "Save the budget" not in page
    assert "it uses the investigation&#39;s, then the triage&#39;s." in page
    connection = re.search(r'name="connection_0".*?<option value="([a-z0-9-]+)"', page, re.S)
    assert connection
    store = runtime_of(client).ai_store

    def save(tokens: str, name: str = connection.group(1)) -> Any:
        return client.post(
            url,
            data={
                "csrf_token": csrf_header(client)["X-CSRF-Token"],
                "revision": str(store.roles_view()["revision"]),
                "connection_0": name,
                "monthly_tokens": tokens,
            },
            follow_redirects=False,
        )

    before = store.roles_view()
    for wrong in ("lots", "12"):
        r = save(wrong)
        assert r.status_code == 422
        assert "Nothing was saved." in r.text
        assert '<details class="role" id="role-response" open>' in r.text
    assert store.roles_view() == before  # a mistyped budget changes no model either

    r = save("200,000")
    assert r.status_code == 303
    assert r.headers["location"] == "/settings/ai?saved=role:response#role-response"
    assert store.role_budgets == {"response": 200_000}
    assert [m["connection"] for m in store.roles_view()["roles"]["response"]] == [
        connection.group(1)
    ]
    page = client.get("/settings/ai?saved=role:response").text
    opened = page.split('id="role-response" open>')[1].split("</details>")[0]
    assert "Role saved." in opened
    assert "of 200,000 tokens" in opened
    assert len(re.findall(r'<details class="role"[^>]* open>', page)) == 1
    assert save("").status_code == 303
    assert store.role_budgets == {}


def test_only_an_admin_sets_a_role_budget(client: TestClient) -> None:
    login(client)
    client.headers.update(csrf_header(client))
    rt = runtime_of(client)
    viewer = client.post("/api/v1/tokens", json={"name": "v", "scopes": ["read"]}).json()["token"]
    r = client.put(
        "/api/v1/ai/roles/response/budget",
        json={"monthly_tokens": 5_000},
        headers={"Authorization": f"Bearer {viewer}"},
    )
    assert r.status_code == 403
    assert rt.ai_store.role_budgets == {}


# --- a case that ends (closed or discarded) ------------------------------------------------


def _close(c: TestClient, case: Case, to: str = "discarded") -> None:
    if to == "closed":
        r = c.post(f"/api/v1/cases/{case.id}/state", json={"state": "open"})
        assert r.status_code == 200, r.text
    r = c.post(
        f"/api/v1/cases/{case.id}/state",
        json={"state": to, "outcome": "false_alarm", "reason": "Done."},
    )
    assert r.status_code == 200, r.text


@pytest.mark.parametrize("to", ["discarded", "closed"])
def test_ending_a_case_withdraws_its_waiting_proposals(client: TestClient, to: str) -> None:
    case = _go(client, Models(proposal("block_address"), proposal("ask_person", None)))
    first, second = _proposals(client)
    r = client.post(f"/api/v1/proposals/{first.id}/decision", json={"decision": "reject"})
    assert r.status_code == 200
    _close(client, case, to)
    states = {p.id: p.state for p in _proposals(client)}
    assert states == {first.id: "rejected", second.id: "withdrawn"}  # a decision stays
    (entry,) = _rows(client, AuditEntry, AuditEntry.action == "proposal.withdrawn")
    assert entry.details == {"proposal": second.id, "action": "ask_person", "reason": to}
    # nobody decides on a case that ended
    late = client.post(f"/api/v1/proposals/{second.id}/decision", json={"decision": "approve"})
    assert late.status_code == 409
    page = client.get(f"/cases/{case.id}").text
    assert "withdrawn: the case ended" in page
    assert f"/proposals/{second.id}/decide" not in page


def _until_response(c: TestClient, models: Models) -> Case:
    """Like ``_go``, up to the response queued and not run."""
    _ready(c)
    runtime_of(c).ai_store.transport = httpx.MockTransport(models)
    canary_hit(c)
    step(c)
    drain(c)
    rt = runtime_of(c)
    call(c, lambda: rt.investigator.drain())
    co = rt.coordinator
    assert co is not None
    call(c, co.sweep)
    (case,) = _rows(c, Case)
    return case


def test_no_response_for_a_case_that_ended(client: TestClient) -> None:
    models = Models(proposal("block_address"))
    case = _until_response(client, models)
    (task,) = _rows(client, CaseTask, CaseTask.kind == "response")
    assert task.state == "queued"
    _close(client, case)
    (task,) = _rows(client, CaseTask, CaseTask.kind == "response")
    assert (task.state, task.reason) == ("skipped", "case_ended")
    rt = runtime_of(client)
    drain(client)

    async def responder() -> None:
        assert rt.responder is not None
        await rt.responder.drain()

    call(client, responder)
    assert models.inputs == []  # nothing asked, nothing spent
    assert _proposals(client) == []
    assert _rows(client, AiTriage, AiTriage.role == "response") == []
    (task,) = _rows(client, CaseTask, CaseTask.kind == "response")
    assert (task.state, task.reason) == ("skipped", "case_ended")


def test_a_case_opened_again_keeps_withdrawn_proposals(client: TestClient) -> None:
    case = _go(client, Models(proposal("block_address")))
    _close(client, case, "closed")
    r = client.post(f"/api/v1/cases/{case.id}/state", json={"state": "open"})
    assert r.status_code == 200
    (p,) = _proposals(client)
    assert p.state == "withdrawn"
