"""The AI triage of an episode (ADR 0047): when it runs, what is checked, what is kept.

The model only writes a recommendation: the level and the confidence never depend on
it. Answers are validated (schema, references to the input, no links) and retried once.
Every call, skip and failure is a row, so silence never reads as "nothing to say". No
test reaches a provider: the store's clients get a fake transport.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from pydantic import ValidationError
from sqlalchemy import func, select
from starlette.testclient import TestClient

from teufelsberg.ai.triage import ACTIONS, LINK, SYSTEM, TriageAnswer, TriageJob, warnings
from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import AiTriage, AuditEntry, Event, LevelChange

from .conftest import csrf_header, login
from .ingest_support import QuietAiClient, call, ev, push, runtime_of

KEY = "mistral-key-not-to-leak-0123456789"
SCANNER = "203.0.113.7"


def answer(**kw: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "summary": "Someone tried a password on the decoy NAS from outside.",
        "hypothesis": "intrusion_attempt",
        "confidence": "medium",
        "relies_on": ["e1", "ip-1"],
        "checks": ["Check whether ip-1 reached any other service."],
        "questions": ["Is anyone allowed to log in to this NAS from outside?"],
        "would_propose": "block_address",
    }
    base.update(kw)
    return base


class Provider:
    """A fake OpenAI-compatible endpoint that answers from a list, then repeats the last."""

    def __init__(self, *answers: dict[str, Any] | str | int) -> None:
        self.answers = list(answers) or [answer()]
        self.calls: list[dict[str, Any]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "mistral-large-2512"}]})
        self.calls.append(json.loads(request.content))
        item = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(item, int):
            return httpx.Response(item, json={"message": "nope"})
        content = item if isinstance(item, str) else json.dumps(item)
        return httpx.Response(
            200,
            headers={"x-request-id": "req-1"},
            json={
                "id": "cmpl-1",
                "model": "mistral-large-2512",
                "choices": [{"message": {"role": "assistant", "content": content}}],
                "usage": {"prompt_tokens": 1200, "completion_tokens": 300},
            },
        )


@pytest.fixture
def make_triage_client(
    ingest_settings: Callable[..., Settings], tmp_path: Path
) -> Callable[..., TestClient]:
    key = tmp_path / "mistral.key"
    key.write_text(KEY + "\n", encoding="utf-8")

    def _make(connections: bool = True, monthly_tokens: int = 10_000_000) -> TestClient:
        doc = ingest_settings().model_dump()
        if connections:
            doc["ai"] = {
                "connections": [
                    {
                        "name": "mistral",
                        "preset": "mistral",
                        "monthly_tokens": monthly_tokens,
                        "key_file": key,
                    }
                ]
            }
        return QuietAiClient(create_app(Settings.model_validate(doc)), client=("198.51.100.5", 1))

    return _make


def _ready(c: TestClient, provider: Provider | None = None, role: bool = True) -> Provider:
    login(c)
    c.headers.update(csrf_header(c))
    fake = provider or Provider()
    runtime_of(c).ai_store.transport = httpx.MockTransport(fake)
    if role:
        rev = c.get("/api/v1/ai/roles").json()["revision"]
        r = c.put(
            "/api/v1/ai/roles/triage",
            json={"models": [{"connection": "mistral"}], "revision": rev},
        )
        assert r.status_code == 200, r.text
    return fake


@pytest.fixture
def client(make_triage_client: Callable[..., TestClient]) -> Iterator[TestClient]:
    with make_triage_client() as c:
        yield c


def canary_hit(c: TestClient, actor: str = SCANNER) -> None:
    body = {
        "local_time_adjusted": "2026-11-20 10:00:00.000000",
        "logtype": 4002,
        "src_host": actor,
        "dst_host": "192.0.2.10",
        "dst_port": 22,
        "node_id": "nas-backup",
        "logdata": {"USERNAME": "root", "PASSWORD": "x"},
    }
    assert push(c, "canary", body).status_code == 202


def step(c: TestClient) -> None:
    service = runtime_of(c).engine_service
    assert service is not None
    call(c, lambda: service.step(datetime.now(UTC)))


def drain(c: TestClient) -> None:
    rt = runtime_of(c)
    call(c, lambda: rt.triager.drain())


def first_event(c: TestClient) -> str:
    async def go() -> str:
        async with runtime_of(c).sessionmaker() as s:
            row = await s.scalar(select(Event.id).order_by(Event.received_at))
            assert row is not None
            return str(row)

    return call(c, go)  # type: ignore[no-any-return]


def triages(c: TestClient) -> list[AiTriage]:
    async def go() -> list[AiTriage]:
        async with runtime_of(c).sessionmaker() as s:
            return list(await s.scalars(select(AiTriage).order_by(AiTriage.created_at)))

    return call(c, go)  # type: ignore[no-any-return]


def run(c: TestClient, event_id: str, trigger: str = "manual") -> AiTriage | None:
    rt = runtime_of(c)
    job = TriageJob(
        site_id=rt.site_ids["default"], event_id=event_id, trigger=trigger, requested_by=None
    )
    return call(c, lambda: rt.triager.run(job, datetime.now(UTC)))  # type: ignore[no-any-return]


# --- the answer ---------------------------------------------------------------------------


def test_the_instructions_calibrate_the_hypothesis() -> None:
    """What the model is told about the context and about weighing an episode: a single
    blocked probe among many is background, not an intrusion attempt."""
    for field in (
        "history",
        "other_actors_same_type_24h",
        "dismissed_same_type_30d",
        "intel",
        "level",
        "inventory",
        "cves",
        "known_exploited",
        "intel_lists",
        "tools",
        "ioc_on",
    ):
        assert field in SYSTEM, field
    assert "indicator of compromise" in SYSTEM  # a list of scanners is not one
    assert "pages" in SYSTEM  # checks anchored to what the person can open
    assert "rarely complete" in SYSTEM  # not in the inventory is not absent
    assert "background" in SYSTEM
    assert "no_lists" in SYSTEM
    assert "known" in SYSTEM  # no reputation without a match
    assert "guide" in SYSTEM  # the guide's steps are not repeated
    assert "already" in SYSTEM  # no check of what the data already shows


def test_the_schema_is_closed() -> None:
    assert "none" in ACTIONS
    TriageAnswer.model_validate(answer())
    for bad in (
        {"summary": "x" * 601},
        {"hypothesis": "aliens"},
        {"checks": ["a"] * 6},
        {"questions": ["a"] * 4},
        {"would_propose": "format_disk"},
        {"extra": "field"},
    ):
        with pytest.raises(ValidationError):
            TriageAnswer.model_validate(answer(**bad))


@pytest.mark.parametrize(
    "text",
    ["see https://evil.example", "go to www.example.com", "[here](x)", "mailto:a@b", "ftp://x"],
)
def test_links_are_found(text: str) -> None:
    assert LINK.search(text)


# --- a triage ------------------------------------------------------------------------------


def test_a_triage_is_recorded_with_aliases_only(client: TestClient) -> None:
    fake = _ready(client)
    canary_hit(client)
    row = run(client, first_event(client))
    assert row is not None
    assert row.status == "ok", row.reason
    assert row.answer is not None
    assert row.answer["hypothesis"] == "intrusion_attempt"
    assert (row.connection, row.model) == ("mistral", "mistral-large-2512")
    assert (row.location_requested, row.location_check) == ("europe", "unverified")
    assert (row.input_tokens, row.output_tokens) == (1200, 300)
    assert row.request_id == "req-1"
    assert row.trigger == "manual"
    sent = json.dumps(fake.calls[0])
    assert SCANNER not in sent
    assert "ip-1" in sent
    # the episode text is given as data, after fixed instructions
    assert fake.calls[0]["messages"][0]["role"] == "system"
    assert "untrusted" in fake.calls[0]["messages"][1]["content"]
    assert SCANNER not in json.dumps(row.input)


def test_the_level_never_depends_on_it(client: TestClient) -> None:
    _ready(client, Provider(answer(hypothesis="benign_scan", confidence="high")))
    canary_hit(client)
    step(client)
    before = client.get("/api/v1/level?site=default").json()[0]
    run(client, first_event(client))
    step(client)
    after = client.get("/api/v1/level?site=default").json()[0]
    assert (before["level"], before["confidence"]) == (after["level"], after["confidence"])


@pytest.mark.parametrize(
    "bad",
    [
        "not json at all",
        answer(relies_on=["e1", "ip-9"]),  # not in the input
        answer(summary="Read more at https://evil.example/x"),
        answer(checks=["Open www.example.com"]),
    ],
)
def test_an_invalid_answer_is_retried_once_then_failed(client: TestClient, bad: Any) -> None:
    fake = _ready(client, Provider(bad))
    canary_hit(client)
    row = run(client, first_event(client))
    assert row is not None
    assert row.status == "failed"
    assert row.answer is None
    assert len(fake.calls) == 2
    assert row.reason in ("invalid_answer", "unknown_reference", "link")


def test_a_discarded_answer_says_which_references_were_wrong(client: TestClient) -> None:
    """An "unknown_reference" alone does not tell whether a model
    always errs the same way. Aliases are pseudonyms: they may be shown and logged;
    anything else the model wrote there is only counted, never stored."""
    bad = answer(relies_on=["e1", "ip-9", "e7", "198.51.100.7", "<b>x</b>"])
    _ready(client, Provider(bad))
    canary_hit(client)
    event_id = first_event(client)
    row = run(client, event_id)
    assert row is not None
    assert (row.status, row.reason) == ("failed", "unknown_reference")
    detail = row.reason_detail or {}
    assert detail["cited"] == ["e7", "ip-9"]
    assert detail["other"] == 2
    assert "e1" in detail["known"]
    assert "198.51.100.7" not in str(detail)
    listed = client.get(f"/api/v1/episodes/{event_id}/triages").json()
    assert listed[0]["reason_detail"] == detail
    page = client.get(f"/episodes/{event_id}").text
    assert "It cited e7, ip-9 and 2 other references" in page
    assert "198.51.100.7" not in page
    assert "&lt;b&gt;" not in page
    assert "<b>x</b>" not in page

    async def go() -> list[AuditEntry]:
        async with runtime_of(client).sessionmaker() as s:
            return list(await s.scalars(select(AuditEntry).where(AuditEntry.action == "ai.triage")))

    assert call(client, go)[-1].details["reason_detail"] == detail


def test_code_flags_an_answer_against_its_own_hypothesis_or_with_a_cve_it_was_not_given(
    client: TestClient,
) -> None:
    """A local model wrote "targeted" for a harmless
    scan and named a CVE the input did not hold. The answer stays; the page says it."""
    odd = answer(
        summary="Targeted malicious reconnaissance rather than background scanning.",
        hypothesis="benign_scan",
        checks=["Check whether CVE-2021-44228 applies to the target."],
    )
    _ready(client, Provider(odd))
    canary_hit(client)
    event_id = first_event(client)
    row = run(client, event_id)
    assert row is not None
    assert row.status == "ok"
    assert warnings(row.answer, row.input) == ["inconsistent", "unknown_cve"]
    page = client.get(f"/episodes/{event_id}").text
    assert "The summary does not match the hypothesis" in page
    assert "names a CVE that is not in the episode" in page


def test_the_prompt_asks_for_a_coherent_summary_and_no_cve_from_outside() -> None:
    assert "never name a CVE that is not in it" in SYSTEM
    assert "it must support the hypothesis you choose" in SYSTEM
    assert "notes: the same facts in sentences" in SYSTEM
    assert "with 0 products seetact cannot tell" in SYSTEM


def test_warnings_read_negations_and_the_input_cves() -> None:
    fine = {"hypothesis": "benign_scan", "summary": "Not targeted: background noise."}
    assert warnings(fine, None) == []
    malicious = {"hypothesis": "intrusion_attempt", "summary": "A targeted attempt."}
    assert warnings(malicious, None) == []
    named = {"hypothesis": "unknown", "summary": "Probes cve-2017-6077.", "checks": []}
    given = {"episode": {"cves": [{"cve": "CVE-2017-6077"}]}, "events": []}
    assert warnings(named, given) == []
    assert warnings(named, {"episode": {"cves": []}, "events": []}) == ["unknown_cve"]


def test_a_retry_can_succeed(client: TestClient) -> None:
    fake = _ready(client, Provider(answer(relies_on=["ip-9"]), answer()))
    canary_hit(client)
    row = run(client, first_event(client))
    assert row is not None
    assert row.status == "ok"
    assert len(fake.calls) == 2


def test_the_retry_says_what_was_wrong_and_never_repeats_the_answer(client: TestClient) -> None:
    """Mistral put names of lists in relies_on and, asked the same
    thing again, did it again. The retry now says which references it may cite."""
    refused = answer(relies_on=["ipsum", "AS201814", "e1"], summary="Listed by ipsum.")
    fake = _ready(client, Provider(refused, answer()))
    canary_hit(client)
    row = run(client, first_event(client))
    assert row is not None
    assert row.status == "ok"
    first, second = fake.calls
    known = "account-1, e1, ip-1, other-1"
    assert f"the only values relies_on may hold: {known}." in first["messages"][1]["content"]
    assert second["messages"][:2] == first["messages"]  # the same conversation
    (added,) = second["messages"][2:]
    assert added["role"] == "user"
    assert f"relies_on may hold only these: {known}." in added["content"]
    assert "ipsum" not in added["content"]  # never the refused answer
    assert "AS201814" not in added["content"]


def test_a_provider_error_is_failed_with_its_code(client: TestClient) -> None:
    _ready(client, Provider(401))
    canary_hit(client)
    row = run(client, first_event(client))
    assert row is not None
    assert (row.status, row.reason) == ("failed", "auth")


def test_no_budget_left_is_said(make_triage_client: Callable[..., TestClient]) -> None:
    with make_triage_client(monthly_tokens=1000) as c:
        _ready(c)
        canary_hit(c)
        first = run(c, first_event(c))  # spends 1500 tokens: the month is over budget
        assert first is not None
        assert first.status == "ok"
        second = run(c, first_event(c))
        assert second is not None
        assert (second.status, second.reason) == ("over_budget", "budget_exhausted")


def test_no_model_for_the_role(client: TestClient) -> None:
    _ready(client, role=False)
    canary_hit(client)
    row = run(client, first_event(client))
    assert row is not None
    assert (row.status, row.reason) == ("skipped", "no_model")


def test_an_unknown_event_is_nothing(client: TestClient) -> None:
    _ready(client)
    assert run(client, "no-such-event") is None


def test_the_audit_entry_holds_hashes_not_values(client: TestClient) -> None:
    _ready(client)
    canary_hit(client)
    row = run(client, first_event(client))
    assert row is not None

    async def go() -> list[AuditEntry]:
        async with runtime_of(client).sessionmaker() as s:
            return list(await s.scalars(select(AuditEntry).where(AuditEntry.action == "ai.triage")))

    (entry,) = call(client, go)
    assert entry.details["input_sha256"] == row.input_sha256
    assert entry.details["answer_sha256"] == row.answer_sha256
    assert entry.details["model"] == "mistral-large-2512"
    assert SCANNER not in json.dumps(entry.details)
    assert "summary" not in json.dumps(entry.details)


# --- when it runs -------------------------------------------------------------------------


def test_a_rise_to_four_triages_its_episodes(client: TestClient) -> None:
    fake = _ready(client)
    canary_hit(client)
    step(client)
    assert client.get("/api/v1/level?site=default").json()[0]["level"] == 4
    drain(client)
    (row,) = triages(client)
    assert (row.trigger, row.status) == ("auto", "ok")
    assert row.first_event_id == first_event(client)
    assert len(fake.calls) == 1
    # nothing new about the episode: no second triage
    step(client)
    drain(client)
    assert len(triages(client)) == 1


def test_no_connection_no_call_no_row(make_triage_client: Callable[..., TestClient]) -> None:
    with make_triage_client(connections=False) as c:
        login(c)
        canary_hit(c)
        step(c)
        drain(c)
        assert triages(c) == []


def test_an_automatic_triage_again_only_with_something_new(client: TestClient) -> None:
    _ready(client)
    canary_hit(client)
    event_id = first_event(client)
    assert run(client, event_id, trigger="auto") is not None
    assert run(client, event_id, trigger="auto") is None  # nothing gained since
    # a manual request always runs
    row = run(client, event_id)
    assert row is not None
    assert row.status == "ok"


def test_at_most_twenty_automatic_triages_per_site_per_hour(client: TestClient) -> None:
    _ready(client)
    for n in range(21):
        canary_hit(client, actor=f"203.0.113.{100 + n}")

    async def ids() -> list[str]:
        async with runtime_of(client).sessionmaker() as s:
            return [str(x) for x in await s.scalars(select(Event.id).order_by(Event.received_at))]

    events = call(client, ids)
    rows = [run(client, e, trigger="auto") for e in events]
    statuses = [r.status for r in rows if r is not None]
    assert statuses[:20] == ["ok"] * 20
    assert statuses[20] == "skipped"
    assert rows[20] is not None
    assert rows[20].reason == "hourly_cap"


def test_at_most_three_episodes_per_rise(client: TestClient) -> None:
    _ready(client)
    for n in range(5):
        canary_hit(client, actor=f"203.0.113.{40 + n}")
    step(client)
    drain(client)
    rt = runtime_of(client)

    async def rises() -> int:
        async with rt.sessionmaker() as s:
            return int(
                await s.scalar(
                    select(func.count())
                    .select_from(LevelChange)
                    .where(LevelChange.to_level >= 4, LevelChange.to_level > LevelChange.from_level)
                )
                or 0
            )

    auto = [t for t in triages(client) if t.trigger == "auto"]
    assert 1 <= len(auto) <= 3 * call(client, rises)
    assert len(auto) < 5


# --- the API ------------------------------------------------------------------------------


def test_asking_for_a_triage_needs_admin_and_runs_in_the_background(client: TestClient) -> None:
    _ready(client)
    canary_hit(client)
    event_id = first_event(client)
    r = client.post(f"/api/v1/episodes/{event_id}/triage")
    assert r.status_code == 202, r.text
    drain(client)
    listed = client.get(f"/api/v1/episodes/{event_id}/triages").json()
    assert [t["status"] for t in listed] == ["ok"]
    assert listed[0]["answer"]["hypothesis"] == "intrusion_attempt"
    assert listed[0]["location"]["label"] == "Europe (EU/EFTA)"
    assert "input" not in listed[0]
    assert client.post("/api/v1/episodes/no-such/triage").status_code == 404

    token = client.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
    client.cookies.clear()
    auth = {"Authorization": f"Bearer {token}"}
    assert client.post(f"/api/v1/episodes/{event_id}/triage", headers=auth).status_code == 403
    assert client.get(f"/api/v1/episodes/{event_id}/triages", headers=auth).status_code == 200


def test_an_episode_shows_the_triages_of_its_first_event(client: TestClient) -> None:
    _ready(client)
    canary_hit(client)
    later = datetime.now(UTC) + timedelta(seconds=1)
    assert push(client, "echo", {"events": [ev(actor=SCANNER, observed=later)]}).status_code == 202
    run(client, first_event(client))

    async def last() -> str:
        async with runtime_of(client).sessionmaker() as s:
            row = await s.scalar(select(Event.id).order_by(Event.received_at.desc()))
            return str(row)

    other = call(client, last)
    listed = client.get(f"/api/v1/episodes/{other}/triages").json()
    assert len(listed) == 1


def test_triages_follow_the_events_retention(client: TestClient) -> None:
    _ready(client)
    canary_hit(client)
    assert run(client, first_event(client)) is not None
    rt = runtime_of(client)
    later = datetime.now(UTC) + timedelta(days=rt.settings.retention.events_days + 3)
    report = call(client, lambda: rt.retention.run_once(later))
    assert report.ai_triages == 1
    assert triages(client) == []


def test_a_triage_claiming_the_same_network_without_neighbours_is_flagged() -> None:
    from teufelsberg.ai.triage import warnings as answer_warnings

    said = {
        "summary": "Seven addresses from the same network sent the same probe.",
        "hypothesis": "benign_scan",
        "checks": [],
        "questions": [],
    }
    alone = {"episode": {"neighbours": {"count": 0}}}
    assert answer_warnings(said, alone) == ["network_claim"]
    assert answer_warnings(said, {"episode": {"neighbours": {"count": 3}}}) == []
    verb = {**said, "summary": "The event targeted a proxy default host."}
    assert answer_warnings(verb, alone) == []


def test_a_denied_targeted_attack_is_not_an_inconsistency() -> None:
    """A real triage: "suggesting a distributed scan rather than a targeted attack" for a
    harmless scan denies the claim; the check must not read it as made."""
    from teufelsberg.ai.triage import says_targeted
    from teufelsberg.ai.triage import warnings as answer_warnings

    real = (
        "6 other addresses produced the same event type in the last 24 hours, and 1 other "
        "address from the same network (Google LLC) did the same simultaneously, suggesting "
        "a distributed scan rather than a targeted attack."
    )
    harmless = {"summary": real, "hypothesis": "benign_scan", "checks": [], "questions": []}
    assert answer_warnings(harmless, {"episode": {"neighbours": {"count": 1}}}) == []
    for denied in (
        "This is not a targeted attack.",
        "There is no sign of a targeted campaign.",
        "Background noise instead of an intrusion attempt.",
        "A scan, not targeted.",
        # a real report: both words of the claim are denied, not only the first
        "The activity aligns with opportunistic scanning rather than a targeted intrusion attempt.",
        "Unlike a targeted probe, it hit every host.",
    ):
        assert not says_targeted(denied), denied
    for said in (
        "A targeted attack on the site.",
        "Not random: a targeted probe of the VPN.",
        "An intrusion attempt was blocked.",
        "This was a targeted intrusion attempt.",
    ):
        assert says_targeted(said), said


def test_triage_checks_never_only_reread_the_data() -> None:
    from teufelsberg.ai.triage import SYSTEM

    assert "Never a step that only re-reads what the data already says" in SYSTEM


def test_long_labels_of_an_answer_wrap_instead_of_widening_their_column() -> None:
    from pathlib import Path

    css = (Path(__file__).parents[1] / "src/teufelsberg/web/static/app.css").read_text()
    assert (
        ".triage .facts { margin: .5rem 0; "
        "grid-template-columns: fit-content(8.5rem) minmax(0, 1fr); }" in css
    )
