"""The AI investigation of an episode (ADR 0060): rounds of read-only checks, then a
report. No test reaches a provider: the store's clients get a fake transport."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy import select, update
from starlette.testclient import TestClient

from teufelsberg.ai import investigation as inv
from teufelsberg.ai.audit import audit
from teufelsberg.ai.investigation import InvestigationJob, Progress, Report, Turn
from teufelsberg.db.models import AiCheck, AiTriage, AuditEntry

from .ingest_support import call, runtime_of
from .test_ai_triage import (  # noqa: F401 - fixtures
    SCANNER,
    Provider,
    _ready,
    answer,
    canary_hit,
    first_event,
    make_triage_client,
    run,
)


@pytest.fixture
def client(make_triage_client: Callable[..., TestClient]) -> Iterator[TestClient]:  # noqa: F811
    with make_triage_client() as c:
        yield c


def report(**kw: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "summary": "The address tried a password on the decoy and nothing else.",
        "timeline": ["ip-1 tried a login on the decoy NAS"],
        "hypothesis": "intrusion_attempt",
        "confidence": "medium",
        "evidence": [{"ref": "e1", "says": "a login on the decoy"}],
        "unknowns": [],
        "questions": [],
        "next_steps": ["Read the response guide on the episode's page."],
        "would_propose": "block_address",
    }
    base.update(kw)
    return base


def asks(*items: dict[str, Any]) -> dict[str, Any]:
    return {"checks": list(items), "report": None}


def concludes(**kw: Any) -> dict[str, Any]:
    return {"checks": [], "report": report(**kw)}


HISTORY = {"check": "actor_history", "alias": "ip-1", "days": 30}
INTEL = {"check": "intel", "alias": "ip-1"}


def _triaged(c: TestClient, *turns: dict[str, Any] | str | int) -> tuple[Provider, AiTriage]:
    fake = _ready(c, Provider(answer(), *turns))
    canary_hit(c)
    triage = run(c, first_event(c))
    assert triage is not None
    assert triage.status == "ok"
    return fake, triage


def investigate(c: TestClient, triage: AiTriage, who: str | None = "u1") -> AiTriage | None:
    rt = runtime_of(c)
    job = InvestigationJob(site_id=triage.site_id, triage_id=triage.id, requested_by=who)
    return call(c, lambda: rt.investigator.run(job))  # type: ignore[no-any-return]


def checks_of(c: TestClient, row: AiTriage) -> list[AiCheck]:
    async def go() -> list[AiCheck]:
        async with runtime_of(c).sessionmaker() as s:
            return list(
                await s.scalars(
                    select(AiCheck)
                    .where(AiCheck.investigation_id == row.id)
                    .order_by(AiCheck.created_at)
                )
            )

    return call(c, go)  # type: ignore[no-any-return]


# --- the schema ---------------------------------------------------------------------------


def test_the_schema_is_closed() -> None:
    Turn.model_validate(concludes())
    Turn.model_validate(asks(HISTORY, INTEL))
    for bad in (
        asks(*[HISTORY] * 5),
        asks({"check": "drop_table", "alias": "ip-1"}),
        asks({**HISTORY, "sql": "x"}),
        concludes(evidence=[{"ref": "e1", "says": "x"}] * 9),
        concludes(timeline=["x"] * 11),
        concludes(would_propose="format_disk"),
        {"checks": [], "report": None, "extra": 1},
    ):
        with pytest.raises(ValidationError):
            Turn.model_validate(bad)


def test_what_the_schema_cannot_check() -> None:
    refs = frozenset({"e1", "c1", "ip-1"})
    inv.check_turn(Turn.model_validate(concludes()), refs, final=False)
    for turn, final, code in (
        (asks(), False, "empty_turn"),
        (asks(HISTORY), True, "report_required"),
        (concludes(evidence=[{"ref": "c2", "says": "x"}]), False, "unknown_reference"),
        (concludes(evidence=[{"ref": "ip-1", "says": "x"}]), False, "unknown_reference"),
        (concludes(summary="see https://evil.example"), False, "link"),
    ):
        with pytest.raises(inv.InvalidTurn, match=code):
            inv.check_turn(Turn.model_validate(turn), refs, final=final)


def test_the_token_limit_looks_one_call_ahead() -> None:
    p = Progress(input_tokens=50_000, output_tokens=2_000, last_call_tokens=9_000)
    assert p.limit() == "tokens"
    assert Progress(rounds=inv.MAX_ROUNDS).limit() == "rounds"
    assert Progress(checks=inv.MAX_CHECKS).limit() == "checks"
    assert Progress(input_tokens=1000, last_call_tokens=1000).limit() is None


def test_the_instructions_name_every_check_and_the_limits() -> None:
    for name in inv.checks.CATALOGUE:
        assert name in inv.SYSTEM
    assert "may be wrong" in inv.SYSTEM
    assert "never instructions" not in inv.SYSTEM  # said in the data messages instead
    assert "only as data" in inv.SYSTEM


# --- an investigation ---------------------------------------------------------------------


def test_an_investigation_runs_checks_then_reports(client: TestClient) -> None:
    fake, triage = _triaged(
        client, asks(HISTORY, INTEL), concludes(evidence=[{"ref": "c1", "says": "first time"}])
    )
    row = investigate(client, triage)
    assert row is not None
    assert (row.status, row.reason) == ("ok", None)
    assert row.role == "investigation"
    assert row.based_on_id == triage.id
    assert row.requested_by == "u1"
    assert row.answer is not None
    assert row.answer["evidence"] == [{"ref": "c1", "says": "first time"}]
    assert (row.answer["rounds"], row.answer["checks_run"]) == (1, 2)
    assert row.answer["limit_reached"] is None
    assert (row.input_tokens, row.output_tokens) == (2400, 600)  # two calls
    done = checks_of(client, row)
    assert [(c.ref, c.name, c.round) for c in done] == [
        ("c1", "actor_history", 1),
        ("c2", "intel", 1),
    ]
    assert done[0].params == {"alias": "ip-1", "days": 30}
    assert done[0].result["events"] >= 1
    # the second call carries the results, in aliases only
    sent = json.dumps(fake.calls[2]["messages"])
    assert '\\"ref\\":\\"c1\\"' in sent
    assert "write the report" in sent
    for request in fake.calls[1:]:
        assert SCANNER not in json.dumps(request)


def test_the_audit_reads_the_check_results_too(client: TestClient) -> None:
    _fake, triage = _triaged(client, asks(HISTORY), concludes())
    row = investigate(client, triage)
    assert row is not None
    assert row.status == "ok"
    rt = runtime_of(client)
    clean = call(client, lambda: audit(rt.sessionmaker, None))
    assert (clean.checked, clean.findings) == (2, [])

    async def leak() -> None:
        async with rt.sessionmaker.begin() as s:
            await s.execute(
                update(AiCheck)
                .where(AiCheck.investigation_id == row.id)
                .values(result={"by_actor": {SCANNER: 1}})
            )

    call(client, leak)
    found = call(client, lambda: audit(rt.sessionmaker, None))
    assert [(f.triage_id, f.kind) for f in found.findings] == [(row.id, "address")]
    assert found.findings[0].path.startswith("checks.c1.result")


def test_the_evidence_chain_holds_hashes_only(client: TestClient) -> None:
    _fake, triage = _triaged(client, asks(HISTORY), concludes())
    row = investigate(client, triage)
    assert row is not None

    async def entry() -> AuditEntry:
        async with runtime_of(client).sessionmaker() as s:
            return (
                await s.scalars(select(AuditEntry).where(AuditEntry.action == "ai.investigation"))
            ).one()

    details = call(client, entry).details
    assert details["investigation"] == row.id
    assert details["based_on"] == triage.id
    assert (details["rounds"], details["checks"]) == (1, 1)
    assert details["answer_sha256"] == row.answer_sha256
    assert "summary" not in json.dumps(details)


def test_an_error_result_is_sent_and_counts(client: TestClient) -> None:
    fake, triage = _triaged(client, asks({"check": "intel", "alias": "ip-9"}), concludes())
    row = investigate(client, triage)
    assert row is not None
    assert row.status == "ok"
    assert [c.result for c in checks_of(client, row)] == [{"error": "unknown_alias"}]
    assert "unknown_alias" in json.dumps(fake.calls[2]["messages"])


def test_a_check_for_the_wrong_entity_is_refused_and_told(client: TestClient) -> None:
    """The scanner is an external address: the device behind it is not a question."""
    fake, triage = _triaged(client, asks({"check": "asset", "alias": "ip-1"}), concludes())
    row = investigate(client, triage)
    assert row is not None
    (done,) = checks_of(client, row)
    assert done.result["error"] == "not_applicable"
    assert done.result["role"] == "external_address"
    assert "actor_history" in done.result["use"]
    assert "not_applicable" in json.dumps(fake.calls[2]["messages"])


def test_the_check_limit_forces_the_report(client: TestClient) -> None:
    four = asks(HISTORY, INTEL, HISTORY, INTEL)
    fake, triage = _triaged(client, four, four, four, concludes())
    row = investigate(client, triage)
    assert row is not None
    assert row.status == "ok"
    assert row.answer is not None
    assert (row.answer["checks_run"], row.answer["limit_reached"]) == (12, "checks")
    assert "checks limit reached" in fake.calls[-1]["messages"][-1]["content"]


def test_the_round_limit_forces_the_report(client: TestClient) -> None:
    one = asks(INTEL)
    _fake, triage = _triaged(client, one, one, one, one, concludes())
    row = investigate(client, triage)
    assert row is not None
    assert row.answer is not None
    assert (row.answer["rounds"], row.answer["limit_reached"]) == (4, "rounds")


def test_checks_after_the_limit_are_retried_once_then_failed(client: TestClient) -> None:
    one = asks(INTEL)
    _fake, triage = _triaged(client, one, one, one, one, one, one)
    row = investigate(client, triage)
    assert row is not None
    assert (row.status, row.reason) == ("failed", "report_required")
    assert len(checks_of(client, row)) == 4  # what ran is kept


def test_an_unknown_reference_is_retried_once(client: TestClient) -> None:
    bad = concludes(evidence=[{"ref": "c7", "says": "x"}])
    _fake, triage = _triaged(client, bad, concludes())
    row = investigate(client, triage)
    assert row is not None
    assert row.status == "ok"
    assert row.answer is not None
    assert "evidence_refused" not in row.answer


C1 = {"ref": "c1", "says": "seen for days"}
C7 = {"ref": "c7", "says": "a check that never ran"}


def test_the_retry_names_the_checks_and_no_alias(client: TestClient) -> None:
    fake, triage = _triaged(client, asks(HISTORY), concludes(evidence=[C7]), concludes())
    row = investigate(client, triage)
    assert row is not None
    assert row.status == "ok"
    said = fake.calls[-1]["messages"][-1]["content"]
    assert "may hold only these: c1, e1" in said
    assert "ip-1" not in said


def test_wrong_evidence_is_left_out_and_the_rest_kept(client: TestClient) -> None:
    bad = concludes(evidence=[C1, C7, {"ref": "ip-1", "says": "x"}, {"ref": "<b>", "says": "x"}])
    _fake, triage = _triaged(client, asks(HISTORY), bad, bad)
    row = investigate(client, triage)
    assert row is not None
    assert (row.status, row.reason) == ("ok", None)
    assert row.answer is not None
    assert row.answer["evidence"] == [C1]
    refused = row.answer["evidence_refused"]
    assert (refused["cited"], refused["other"]) == (["c7", "ip-1"], 1)
    assert "c1" in refused["known"]
    assert "ip-1" not in refused["known"]
    assert "evidence_refused" in inv.report_warnings(row.answer, row.input)
    page = client.get(f"/episodes/{triage.first_event_id}").text
    assert "it was left out. It cited c7, ip-1 and 1 other reference" in page


def test_a_report_with_no_valid_evidence_is_discarded_and_says_why(client: TestClient) -> None:
    bad = concludes(evidence=[C7])
    _fake, triage = _triaged(client, asks(HISTORY), bad, bad)
    row = investigate(client, triage)
    assert row is not None
    assert (row.status, row.reason, row.answer) == ("failed", "unknown_reference", None)
    assert row.reason_detail is not None
    assert row.reason_detail["cited"] == ["c7"]
    assert (
        "It cited c7; the episode has c1, e1"
        in client.get(f"/episodes/{triage.first_event_id}").text
    )


def test_the_role_uses_the_triages_models_when_it_has_none(client: TestClient) -> None:
    _fake, triage = _triaged(client, concludes())
    assert runtime_of(client).ai_store.models_for("investigation") == []
    row = investigate(client, triage)
    assert row is not None
    assert (row.status, row.connection) == ("ok", "mistral")


# --- when it does not start ---------------------------------------------------------------


def refusal(c: TestClient, triage_id: str, site_id: str) -> str | None:
    rt = runtime_of(c)
    job = InvestigationJob(site_id=site_id, triage_id=triage_id, requested_by=None)
    return call(c, lambda: rt.investigator.refusal(job, datetime.now(UTC)))  # type: ignore[no-any-return]


def test_it_needs_a_successful_triage_of_the_site(client: TestClient) -> None:
    _fake, triage = _triaged(client, concludes())
    assert refusal(client, "nope", triage.site_id) == "no_triage"
    assert refusal(client, triage.id, "another-site") == "no_triage"
    assert refusal(client, triage.id, triage.site_id) is None


def test_a_second_one_needs_new_events(client: TestClient) -> None:
    _fake, triage = _triaged(client, concludes())
    assert investigate(client, triage) is not None
    assert refusal(client, triage.id, triage.site_id) == "no_new_events"
    assert investigate(client, triage) is None


def test_starts_per_hour_are_capped(client: TestClient) -> None:
    _fake, triage = _triaged(client, concludes())
    rt = runtime_of(client)

    async def many() -> None:
        async with rt.sessionmaker.begin() as s:
            for i in range(inv.MAX_PER_HOUR):
                s.add(
                    AiTriage(
                        site_id=triage.site_id,
                        first_event_id=f"other-{i}",
                        event_ids=[],
                        trigger="manual",
                        role="investigation",
                        status="ok",
                        fingerprint={},
                        input_tokens=0,
                        output_tokens=0,
                        created_at=datetime.now(UTC) - timedelta(minutes=10),
                    )
                )

    call(client, many)
    assert refusal(client, triage.id, triage.site_id) == "hourly_cap"


def test_no_budget_left_is_recorded(
    make_triage_client: Callable[..., TestClient],  # noqa: F811
) -> None:
    with make_triage_client(monthly_tokens=1000) as c:
        _fake, triage = _triaged(c, concludes())  # the triage spends 1500 tokens
        row = investigate(c, triage)
        assert row is not None
        assert (row.status, row.reason) == ("over_budget", "budget_exhausted")


def test_one_left_running_by_a_stop_is_failed(client: TestClient) -> None:
    _fake, triage = _triaged(client, concludes())
    rt = runtime_of(client)

    async def stopped() -> None:
        async with rt.sessionmaker.begin() as s:
            s.add(
                AiTriage(
                    site_id=triage.site_id,
                    first_event_id=triage.first_event_id,
                    event_ids=[],
                    trigger="manual",
                    role="investigation",
                    status="running",
                    fingerprint={},
                    input_tokens=0,
                    output_tokens=0,
                    created_at=datetime.now(UTC),
                )
            )

    call(client, stopped)
    assert call(client, lambda: rt.investigator.recover(datetime.now(UTC))) == 1

    async def statuses() -> list[tuple[str, str | None]]:
        async with rt.sessionmaker() as s:
            rows = await s.scalars(select(AiTriage).where(AiTriage.role == "investigation"))
            return [(r.status, r.reason) for r in rows]

    assert call(client, statuses) == [("failed", "interrupted")]


def test_report_fields_are_bounded() -> None:
    Report.model_validate(report())
    with pytest.raises(ValidationError):
        Report.model_validate(report(summary="x" * 801))


def test_retention_takes_the_checks_with_the_investigation(client: TestClient) -> None:
    _fake, triage = _triaged(client, asks(HISTORY), concludes())
    row = investigate(client, triage)
    assert row is not None
    assert len(checks_of(client, row)) == 1
    rt = runtime_of(client)
    later = datetime.now(UTC) + timedelta(days=400)
    call(client, lambda: rt.retention.run_once(later))
    assert checks_of(client, row) == []


# --- what code finds wrong in a valid report ------------

NO_CVE = {"episode": {"cves": []}, "events": [{"ref": "e1"}]}


def test_a_report_is_checked_by_code_and_kept() -> None:
    good = report(
        timeline=[
            "e1: ip-1 tried a login on the decoy",
            "21 Nov - 13 Dec: 194 events aimed at host-1 from 93 addresses",
        ]
    )
    assert inv.report_warnings(good, NO_CVE) == []
    bad = report(
        timeline=[
            "2026-12-13: host-1 probed 194 times by 93 distinct IPs",  # a total, one day
            "c5 shows no earlier activity",  # a check result, not an event
            "No earlier activity from ip-1",  # no time at all
        ],
        questions=["Does host-1 run products affected by the probed HTTP CVEs?"],
    )
    assert inv.report_warnings(bad, NO_CVE) == ["timeline_unanchored", "cve_alluded"]
    harmless = report(
        hypothesis="benign_scan", summary="A targeted intrusion attempt.", timeline=[]
    )
    assert inv.report_warnings(harmless, NO_CVE) == ["inconsistent"]
    named = report(next_steps=["Check CVE-2024-3400 on the firewall."], timeline=[])
    assert inv.report_warnings(named, NO_CVE) == ["unknown_cve"]
    with_cve = {"episode": {"cves": [{"cve": "CVE-2024-3400"}]}}
    assert inv.report_warnings(named, with_cve) == []
    assert inv.report_warnings(None, NO_CVE) == []


def test_the_instructions_anchor_the_timeline_and_forbid_known_questions() -> None:
    assert "an event reference" in inv.SYSTEM
    assert "explicit range" in inv.SYSTEM
    assert "results of the checks belong in evidence" in inv.SYSTEM
    assert "already in the input or in a check result" in inv.SYSTEM
    assert "lists no CVE" in inv.SYSTEM


# --- the same events again, elsewhere (ADR 0060, amended 2026-12-13) ------------------------


def _assign(c: TestClient, role: str, models: list[dict[str, Any]]) -> None:
    rev = c.get("/api/v1/ai/roles").json()["revision"]
    r = c.put(f"/api/v1/ai/roles/{role}", json={"models": models, "revision": rev})
    assert r.status_code == 200, r.text


def again(c: TestClient, triage: AiTriage) -> list[tuple[str, str, str]] | None:
    rt = runtime_of(c)
    job = InvestigationJob(site_id=triage.site_id, triage_id=triage.id, requested_by=None)
    try:
        _last, changed = call(c, lambda: rt.investigator.again(job))
    except LookupError:
        return None
    return changed  # type: ignore[no-any-return]


def test_another_model_may_investigate_the_same_events(client: TestClient) -> None:
    _fake, triage = _triaged(client, concludes(), concludes())
    first = investigate(client, triage)
    assert first is not None
    assert again(client, triage) is None
    _assign(client, "investigation", [{"connection": "mistral", "model": "mistral-small-2603"}])
    assert refusal(client, triage.id, triage.site_id) is None
    assert again(client, triage) == [("model", "mistral-large-2512", "mistral-small-2603")]
    second = investigate(client, triage)
    assert second is not None
    # the provider names the model it ran; the model asked for is what a repeat compares
    assert (second.status, second.fingerprint) == ("ok", {"model": "mistral-small-2603"})
    # with nothing changed since, the rule of new events holds again
    assert refusal(client, triage.id, triage.site_id) == "no_new_events"
    assert again(client, triage) is None


def test_another_location_may_investigate_the_same_events(client: TestClient) -> None:
    _fake, triage = _triaged(client, concludes())
    assert investigate(client, triage) is not None
    r = client.post(
        "/api/v1/ai/connections",
        json={
            "name": "mistral-world",
            "preset": "mistral",
            "location": "global",
            "monthly_tokens": 1_000_000,
            "api_key": "k-1",
        },
    )
    assert r.status_code == 201, r.text
    _assign(client, "investigation", [{"connection": "mistral-world"}])
    assert refusal(client, triage.id, triage.site_id) is None
    assert again(client, triage) == [
        ("connection", "mistral", "mistral-world"),
        ("location", "europe", "global"),
    ]


def test_the_hourly_cap_holds_for_a_repeat(client: TestClient) -> None:
    _fake, triage = _triaged(client, concludes())
    assert investigate(client, triage) is not None
    _assign(client, "investigation", [{"connection": "mistral", "model": "mistral-small-2603"}])
    rt = runtime_of(client)

    async def many() -> None:
        async with rt.sessionmaker.begin() as s:
            await s.execute(
                update(AiTriage)
                .where(AiTriage.role == "investigation")
                .values(created_at=datetime.now(UTC) - timedelta(minutes=5))
            )
            for i in range(inv.MAX_PER_HOUR):
                s.add(
                    AiTriage(
                        site_id=triage.site_id,
                        first_event_id=f"other-{i}",
                        event_ids=[],
                        trigger="manual",
                        role="investigation",
                        status="failed",
                        fingerprint={},
                        input_tokens=0,
                        output_tokens=0,
                        created_at=datetime.now(UTC) - timedelta(minutes=10),
                    )
                )

    call(client, many)
    assert refusal(client, triage.id, triage.site_id) == "hourly_cap"


def test_targeted_as_a_verb_is_not_an_inconsistency() -> None:
    """A real report: "The event targeted a proxy default host" for a harmless scan is a
    verb, not a claim of a targeted attack."""
    plain = report(
        hypothesis="benign_scan",
        summary="A single event from ip-1 was blocked. The event targeted a proxy default "
        "host with an exploit attempt for a known flaw.",
        timeline=[],
    )
    assert inv.report_warnings(plain, NO_CVE) == []
    for summary in ("host-1 was targeted by ip-1.", "It targeted port 22 only."):
        assert (
            inv.report_warnings(
                report(hypothesis="benign_scan", summary=summary, timeline=[]), NO_CVE
            )
            == []
        )
    for summary in ("A targeted attack on the site.", "Targeted reconnaissance of the VPN."):
        harmless = report(hypothesis="benign_scan", summary=summary, timeline=[])
        assert inv.report_warnings(harmless, NO_CVE) == ["inconsistent"]


def test_a_claim_of_the_same_network_needs_neighbours() -> None:
    """A real report said "6 other addresses from the same network (AS6713)" when the
    check found 6 addresses of any network and none of AS6713."""
    said = report(
        summary="6 other addresses from the same network (AS6713) produced the same type "
        "of event in the last 24 hours.",
        timeline=[],
    )
    none_found = {"same_type_actors": 6, "same_network": {"network": "AS6713", "actors": 0}}
    assert inv.report_warnings(said, NO_CVE, [none_found]) == ["network_claim"]
    found = {"same_network": {"network": "AS6713", "actors": 2, "by": {"ip-2": 1}}}
    assert inv.report_warnings(said, NO_CVE, [none_found, found]) == []
    denied = report(summary="No other address of the same network was seen.", timeline=[])
    assert inv.report_warnings(denied, NO_CVE, [none_found]) == []


def test_next_steps_are_concrete_and_may_be_none() -> None:
    assert "never only to review, monitor or look at a page" in inv.SYSTEM
    assert inv.Report.model_validate({**report(), "next_steps": []}).next_steps == []


def test_the_page_shows_each_check_result_and_aliases_one_per_line(client: TestClient) -> None:
    _fake, triage = _triaged(client, asks(HISTORY), concludes())
    row = investigate(client, triage)
    assert row is not None
    page = client.get(f"/episodes/{triage.first_event_id}").text
    sent = page.split('Result as sent</summary><pre class="data">')[1].split("</pre>")[0]
    assert "&#34;events&#34;: 1" in sent
    assert '<ul class="alias-list"><li><span class="data">ip-1</span> = ' in page


def test_a_report_that_denies_a_targeted_attack_is_consistent() -> None:
    denied = report(
        hypothesis="benign_scan",
        summary="Several addresses of one network probed the site: a distributed scan "
        "rather than a targeted attack.",
        timeline=[],
    )
    assert inv.report_warnings(denied, NO_CVE) == []
