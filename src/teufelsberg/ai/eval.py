# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""``seetact ai eval`` (ADR 0047, point 9): the triage over the shipped scenarios.

Each scenario may label episodes (``triage:`` in its YAML) with the hypotheses it
accepts. The evaluation replays the scenario through the engine, builds each labelled
episode's input exactly as the triage does (aliases, bounds, correlations, dismissals,
and the context: earlier events, other addresses, earlier dismissals, the level),
asks the chosen model with the triage's own instructions and checks, and scores the
hypothesis. Opt-in and paid: the calls count in the connection's budget, and the run
stops when it is used up. Nothing is stored but the usage: scenarios are not episodes.

``--role response`` (ADR 0072) triages each episode, then, when the triage sees an
intrusion as the coordinator requires, asks the role ``response`` and scores its proposals
against the scenario's ``expect_actions``.

``--role verify`` (ADR 0071, point 5) looks again after an action as the product does:
the scenario's events from the action to the check, judged by ``verification.judge``,
then the role ``verify`` on the same counts. The final verdict follows the product's
rule: a model can only make ``fixed`` more cautious.
"""

from __future__ import annotations

import dataclasses
import functools
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

from teufelsberg import actions
from teufelsberg.ai.checks import CATALOGUE, AliasBook, CheckContext
from teufelsberg.ai.episode_input import (
    ListedContacts,
    Neighbours,
    TriageInput,
    build_input,
    context_from,
    episode_types,
    scenario_facts,
)
from teufelsberg.ai.eval_world import Hit, Replayed, world
from teufelsberg.ai.triage import HARMLESS, HYPOTHESES, MALICIOUS, ask, messages_for, warnings
from teufelsberg.config import normalise_name
from teufelsberg.contacts import contacts_among, only_contacts
from teufelsberg.engine.config import EngineConfig
from teufelsberg.engine.correlation.rules import Rule
from teufelsberg.engine.model import (
    ConfidenceChanged,
    EventDismissed,
    EventSeen,
    LevelChanged,
)
from teufelsberg.engine.pipeline import CORRELATION_SOURCE, Pipeline
from teufelsberg.engine.scenarios import T0, Scenario, config_for, scenario_inputs
from teufelsberg.episodes import group
from teufelsberg.neighbours import OVERLAP, network_key
from teufelsberg.precedents import WAVE
from teufelsberg.scenarios import ScenarioCatalogue

if TYPE_CHECKING:
    from teufelsberg.ai.connections import AiStore

SITE = "scenario"  # the same name as the investigation's world (eval_world.SITE)


@dataclass(frozen=True)
class Case:
    scenario: Scenario
    actor: str
    at_s: int
    expect: tuple[str, ...]
    # the investigation's checks that should change the reading (ADR 0060, point 8)
    checks: tuple[str, ...] = ()
    # the actions that answer it (ADR 0072); () when nothing should be done, None when
    # the scenario does not say
    expect_actions: tuple[str, ...] | None = None


@dataclass
class Result:
    scenario: str
    actor: str
    expect: tuple[str, ...]
    got: str | None
    confidence: str | None
    error: str | None
    input_tokens: int = 0
    output_tokens: int = 0
    events: int = 0
    notes: list[str] = field(default_factory=list)
    cited: list[str] = field(default_factory=list)  # references not in the input, if any
    warnings: list[str] = field(default_factory=list)  # what code found wrong in the answer

    @property
    def correct(self) -> bool:
        return self.got is not None and self.got in self.expect


def cases(scenarios: Iterable[Scenario]) -> list[Case]:
    out = []
    for s in scenarios:
        for c in s.triage:
            unknown = [x for x in c["expect"] if x not in HYPOTHESES]
            if unknown:
                raise ValueError(f"{s.name}: unknown hypothesis {unknown[0]!r}")
            wanted = tuple(c.get("checks") or ())
            unknown = [x for x in wanted if x not in CATALOGUE]
            if unknown:
                raise ValueError(f"{s.name}: unknown check {unknown[0]!r}")
            expect_actions = c.get("expect_actions")
            if expect_actions is not None:
                unknown = [x for x in expect_actions if x not in actions.CATALOGUE]
                if unknown:
                    raise ValueError(f"{s.name}: unknown action {unknown[0]!r}")
                expect_actions = tuple(expect_actions)
            elif set(c["expect"]) <= HARMLESS:
                expect_actions = ()  # nothing to do about a harmless episode
            out.append(
                Case(
                    s,
                    c["actor"],
                    int(c["at_s"]),
                    tuple(c["expect"]),
                    wanted,
                    expect_actions,
                )
            )
    return out


def case_input(case: Case, config: EngineConfig, rules: list[Rule]) -> TriageInput:
    """The triage input of a labelled episode: the scenario replayed through the
    engine, the actor's episode as of ``at``."""
    return _replay(case, config, rules)[0]


def _replay(case: Case, config: EngineConfig, rules: list[Rule]) -> tuple[TriageInput, Replayed]:
    """The triage input, and what the engine made of the scenario up to the episode
    (for the investigation's world)."""
    until = T0 + timedelta(seconds=case.at_s)
    pipeline = Pipeline(config_for(config, case.scenario), rules)
    events: dict[str, dict[str, Any]] = {}
    correlations: dict[str, list[dict[str, Any]]] = {}
    found_hits: list[Hit] = []
    rises: list[tuple[int, set[str]]] = []  # each rise of the level, with its signals
    for applied in pipeline.feed_all(scenario_inputs(case.scenario)):
        inp = applied.input
        if inp.at > until:
            break
        for change in applied.changes:
            if isinstance(change, LevelChanged) and change.to_level > (change.from_level or 0):
                signals = {
                    str(c.get("signal")) for c in change.explanation.get("contributions", [])
                }
                rises.append((change.to_level, signals))
        if isinstance(inp, EventSeen) and inp.source_id == CORRELATION_SOURCE:
            found_hits.append(Hit(inp.at, inp.type, tuple(inp.members)))
            for member in inp.members:
                hits = correlations.setdefault(member, [])
                if all(h["rule"] != inp.type for h in hits):
                    hits.append({"rule": inp.type, "title": inp.type})
        elif isinstance(inp, EventSeen):
            events[inp.event_id] = _event(case.scenario, inp)
        elif isinstance(inp, EventDismissed):
            for event_id in inp.event_ids:
                if event_id in events:
                    events[event_id]["dismissed"] = {"category": inp.category}
    own = [e for e in events.values() if e["actor"] == case.actor]
    if not own:
        raise ValueError(f"{case.scenario.name}: no event of {case.actor} by {case.at_s} s")
    episodes = group(own, since=T0, until=until, correlations=correlations)
    newest = episodes[0]  # newest first: the actor's episode as of ``at``
    members = {e["id"] for e in newest["items"]}
    chosen = [e for e in own if e["id"] in members]
    facts: dict[str, dict[str, Any]] = {
        case.actor: {"internal": bool(chosen[0].get("actor_internal"))}
    }
    if case.actor in case.scenario.network and not facts[case.actor]["internal"]:
        facts[case.actor]["network"] = case.scenario.network[case.actor]
    for peer in {str(e["peer"]) for e in chosen if e.get("peer")} - {case.actor}:
        facts[peer] = {"internal": False}
        if peer in case.scenario.network:
            facts[peer]["network"] = case.scenario.network[peer]
    raised = [to for to, signals in rises if signals & members]
    context = context_from(
        chosen,
        events.values(),
        has_lists=case.scenario.lists,  # an event's own match counts either way
        level_raised=bool(raised),
        level_to=max(raised) if raised else None,
        **_inventory(case.scenario),
        tools=tuple(sorted(set(case.scenario.sources.values()))),
        scenarios=scenario_facts(chosen, _catalogue().lookup),
    )
    if not facts[case.actor]["internal"]:
        context = dataclasses.replace(
            context, neighbours=_neighbours(case, chosen, events.values())
        )
    if only_contacts(chosen):
        end = max(datetime.fromisoformat(e["received_at"]) for e in chosen)
        found = contacts_among(
            (
                (e.get("actor"), e.get("peer"))
                for e in events.values()
                if only_contacts([e])
                and end - WAVE <= datetime.fromisoformat(e["received_at"]) <= end
            ),
            _organisation(case.scenario),
        )
        context = dataclasses.replace(
            context,
            listed_contacts=ListedContacts(
                found.devices, found.addresses, found.networks, found.more_networks
            ),
        )
    built = build_input(chosen, correlations=correlations, facts=facts, context=context)
    return built, Replayed(events, found_hits)


def _organisation(scenario: Scenario) -> Callable[[str], Any]:
    """An address's organisation as the scenario declares it, else none (its /24)."""
    from teufelsberg.geoip import Organisation

    def lookup(address: str) -> Organisation | None:
        facts = scenario.network.get(address) or {}
        if facts.get("asn") is None:
            return None
        return Organisation(asn=int(facts["asn"]), name=str(facts.get("organisation") or ""))

    return lookup


def _neighbours(
    case: Case, chosen: list[dict[str, Any]], seen: Iterable[dict[str, Any]]
) -> Neighbours | None:
    """The neighbours of the actor's network as the product counts them (ADR 0070,
    point 4), from the scenario's events up to the episode."""
    org = _organisation(case.scenario)
    mine = network_key(case.actor, org)
    if mine is None:
        return None
    start = min(datetime.fromisoformat(e["received_at"]) for e in chosen) - OVERLAP
    end = max(datetime.fromisoformat(e["received_at"]) for e in chosen) + OVERLAP
    targets = {e["target"] for e in chosen if e.get("target")}
    types = set(episode_types(chosen))
    same_target: set[str] = set()
    same_types: set[str] = set()
    for e in seen:
        other = e.get("actor")
        if not other or other == case.actor or e.get("actor_internal"):
            continue
        if (case.scenario.network.get(other) or {}).get("proxy"):
            continue  # a CDN's address is not a neighbour (ADR 0070)
        if not start <= datetime.fromisoformat(e["received_at"]) <= end:
            continue
        if network_key(other, org) != mine:
            continue
        if e.get("target") in targets:
            same_target.add(other)
        if e.get("type") in types:
            same_types.add(other)
    found = same_target | same_types
    return Neighbours(
        count=len(found),
        network=mine[1] if mine[0].startswith("as") else "same /24 or /48",
        same_target=len(same_target),
        same_types=len(same_types),
    )


@functools.cache
def _catalogue() -> ScenarioCatalogue:
    """CrowdSec's scenario catalogue as the package ships it."""
    catalogue = ScenarioCatalogue(Path("/nonexistent"))
    catalogue.load()
    return catalogue


def _inventory(scenario: Scenario) -> dict[str, Any]:
    """The inventory context of a scenario that declares one, as the database gives it."""
    if scenario.inventory is None:
        return {}
    counts: dict[str, int] = {}
    for item in scenario.inventory:
        name = normalise_name(item["vendor"])
        counts[name] = counts.get(name, 0) + 1
    return {
        "inventory_products": len(scenario.inventory),
        "inventory_vendors": tuple(sorted(counts, key=lambda v: (-counts[v], v))),
        "cve_in_inventory": {c: True for item in scenario.inventory for c in item["cves"]},
    }


def _event(scenario: Scenario, e: EventSeen) -> dict[str, Any]:
    outcome = e.attributes.get("outcome")
    return {
        "id": e.event_id,
        "site": SITE,
        "source": e.source_id,
        "source_class": scenario.sources.get(e.source_id, ""),
        "received_at": e.at.isoformat(),
        "category": e.category,
        "type": e.type,
        "severity": e.severity,
        "count": 1,
        "actor": e.actor,
        "actor_internal": e.actor_internal,
        "peer": e.peer,
        "target": e.target,
        # where the events API puts it, so the episode's outcome is the triage's own
        "outcome": outcome if outcome in ("blocked", "not_blocked") else None,
        "dismissed": None,
        "expected": None,
        "attributes": {**e.attributes, **({"outcome": outcome} if outcome else {})},
    }


async def evaluate(
    store: AiStore,
    connection: str,
    model: str | None,
    selected: list[Case],
    now: datetime,
    *,
    config: EngineConfig | None = None,
    rules: list[Rule] | None = None,
    on_result: Callable[[Result], None] | None = None,
) -> list[Result]:
    """Triage each case with one connection; stop asking once its budget is used up."""
    if config is None or rules is None:
        from teufelsberg.engine.config import load_engine_config
        from teufelsberg.engine.correlation.rules import load_rules

        config = config or load_engine_config(None)
        rules = rules if rules is not None else load_rules(None)
    entry = store.entries[connection]
    chosen_model = model or entry.resolved.model
    results: list[Result] = []
    for case in selected:
        built = case_input(case, config, rules)
        result = Result(case.scenario.name, case.actor, case.expect, None, None, None)
        result.events = len(built.payload["events"])
        if not await store.can_spend(connection, now):
            result.error = "budget_exhausted"
        else:
            asked = await ask(store, connection, chosen_model, messages_for(built), built, now)
            result.input_tokens, result.output_tokens = asked.input_tokens, asked.output_tokens
            if asked.answer is not None:
                result.got = asked.answer.hypothesis
                result.confidence = asked.answer.confidence
                result.warnings = warnings(asked.answer.model_dump(), built.payload)
            else:
                result.error = asked.error
                result.cited = list((asked.detail or {}).get("cited") or [])
        results.append(result)
        if on_result is not None:
            on_result(result)
    return results


INVALID = ("invalid_answer", "unknown_reference", "link")


def summary(results: list[Result]) -> dict[str, Any]:
    """The score, and the two errors that do not weigh the same: a harmless episode read
    as an intrusion (a false alarm) and an intrusion read as harmless (missed). An
    unknown is neither: the model said it cannot judge. ``matrix`` counts, by expected
    hypotheses, what came back."""
    harmless = [r for r in results if set(r.expect) <= HARMLESS]
    malicious = [r for r in results if set(r.expect) <= MALICIOUS]
    matrix: dict[str, dict[str, int]] = {}
    invalid_by: dict[str, int] = {}
    cited: dict[str, int] = {}
    for r in results:
        if r.error in INVALID:
            invalid_by[r.error] = invalid_by.get(r.error, 0) + 1
        for ref in r.cited:
            cited[ref] = cited.get(ref, 0) + 1
        got = r.got or ("invalid" if r.error in INVALID else r.error or "none")
        row = matrix.setdefault("|".join(r.expect), {})
        row[got] = row.get(got, 0) + 1
    return {
        "total": len(results),
        "correct": sum(1 for r in results if r.correct),
        "invalid": sum(1 for r in results if r.error in INVALID),
        # discarded answers by kind, and the references cited most: whether a model
        # always errs the same way
        "invalid_by": dict(sorted(invalid_by.items())),
        "cited": dict(sorted(cited.items(), key=lambda kv: (-kv[1], kv[0]))),
        # valid answers code still finds wrong: a summary against the hypothesis, a CVE
        # that was not in the input
        "inconsistent": sum(1 for r in results if "inconsistent" in r.warnings),
        "unknown_cve": sum(1 for r in results if "unknown_cve" in r.warnings),
        "not_run": sum(1 for r in results if r.error == "budget_exhausted"),
        "tokens": sum(r.input_tokens + r.output_tokens for r in results),
        "harmless": len(harmless),
        "false_alarms": sum(1 for r in harmless if r.got in MALICIOUS),
        "malicious": len(malicious),
        "missed": sum(1 for r in malicious if r.got in HARMLESS),
        "matrix": matrix,
    }


# --- the investigation (ADR 0060, point 8) -----------------------------------------------


@dataclass
class InvestigationResult:
    """One labelled episode: the triage, then the investigation that starts from it."""

    scenario: str
    actor: str
    expect: tuple[str, ...]
    wanted: tuple[str, ...]  # checks that should change the reading
    triage_got: str | None = None
    triage_confidence: str | None = None
    got: str | None = None
    confidence: str | None = None
    error: str | None = None  # the triage's, or the investigation's when it failed
    asked: list[str] = field(default_factory=list)  # check names, in order
    # checks asked for an entity they do not fit, refused before running
    not_applicable: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)  # what code found in the report
    rounds: int = 0
    triage_tokens: int = 0
    tokens: int = 0  # the investigation's
    cost: float | None = None
    limit: str | None = None

    @property
    def triage_correct(self) -> bool:
        return self.triage_got is not None and self.triage_got in self.expect

    @property
    def correct(self) -> bool:
        return self.got is not None and self.got in self.expect

    @property
    def wanted_asked(self) -> int:
        return sum(1 for c in set(self.wanted) if c in self.asked)


async def evaluate_investigations(
    store: AiStore,
    connection: str,
    model: str | None,
    selected: list[Case],
    now: datetime,
    *,
    config: EngineConfig | None = None,
    rules: list[Rule] | None = None,
    on_result: Callable[[InvestigationResult], None] | None = None,
) -> list[InvestigationResult]:
    """For each case, the triage and then the investigation, as the product runs them:
    the investigation starts from the triage's answer, and its checks read a world built
    from the scenario (``eval_world``), never the instance. Both count in the
    connection's budget; the run stops asking once it is used up."""
    from teufelsberg.ai.investigation import conduct, report_warnings

    if config is None or rules is None:
        from teufelsberg.engine.config import load_engine_config
        from teufelsberg.engine.correlation.rules import load_rules

        config = config or load_engine_config(None)
        rules = rules if rules is not None else load_rules(None)
    chosen_model = model or store.entries[connection].resolved.model
    results: list[InvestigationResult] = []
    for case in selected:
        built, replayed = _replay(case, config, rules)
        result = InvestigationResult(case.scenario.name, case.actor, case.expect, case.checks)
        results.append(result)
        if not await store.can_spend(connection, now):
            result.error = "budget_exhausted"
        else:
            asked = await ask(store, connection, chosen_model, messages_for(built), built, now)
            result.triage_tokens = asked.input_tokens + asked.output_tokens
            if asked.answer is None:
                result.error = f"triage_{asked.error}"
            else:
                result.triage_got = asked.answer.hypothesis
                result.triage_confidence = asked.answer.confidence
                until = T0 + timedelta(seconds=case.at_s)
                if not await store.can_spend(connection, now):
                    result.error = "budget_exhausted"
                    if on_result is not None:
                        on_result(result)
                    continue
                async with world(case.scenario, replayed, until, rules) as w:
                    ctx = CheckContext(w, w.site_id, AliasBook.of(built.aliases), now=until)
                    done = await conduct(
                        store,
                        connection,
                        chosen_model,
                        ctx,
                        built,
                        asked.answer.model_dump(),
                        now,
                    )
                result.asked = [r.check for r in done.asked]
                result.not_applicable = list(done.progress.not_applicable)
                result.rounds = done.progress.rounds
                result.tokens = done.progress.tokens
                result.cost = done.progress.cost
                if done.answer is not None:
                    result.warnings = report_warnings(done.answer, built.payload)
                    result.got = done.answer["hypothesis"]
                    result.confidence = done.answer["confidence"]
                    result.limit = done.answer.get("limit_reached")
                else:
                    result.error = done.reason
        if on_result is not None:
            on_result(result)
    return results


def investigation_summary(results: list[InvestigationResult]) -> dict[str, Any]:
    """The investigation against the triage on the same episodes (v0.3 is done when it
    is at least as accurate, with fewer unknowns), and the share of wanted checks
    asked."""
    ran = [r for r in results if r.got is not None]
    harmless = [r for r in ran if set(r.expect) <= HARMLESS]
    malicious = [r for r in ran if set(r.expect) <= MALICIOUS]
    wanted = sum(len(set(r.wanted)) for r in ran)
    costs = [r.cost for r in results if r.cost is not None]
    return {
        "total": len(results),
        "investigated": len(ran),
        # on the episodes both answered: the fair comparison
        "triage_correct": sum(1 for r in ran if r.triage_correct),
        "correct": sum(1 for r in ran if r.correct),
        "triage_unknown": sum(1 for r in ran if r.triage_got == "unknown"),
        "unknown": sum(1 for r in ran if r.got == "unknown"),
        "triage_false_alarms": sum(1 for r in harmless if r.triage_got in MALICIOUS),
        "false_alarms": sum(1 for r in harmless if r.got in MALICIOUS),
        "triage_missed": sum(1 for r in malicious if r.triage_got in HARMLESS),
        "missed": sum(1 for r in malicious if r.got in HARMLESS),
        "wanted_checks": wanted,
        "wanted_asked": sum(r.wanted_asked for r in ran),
        "checks": sum(len(r.asked) for r in ran),
        # a model that keeps asking checks for the wrong entity reads its catalogue badly
        "not_applicable": dict(
            sorted(Counter(name for r in results for name in r.not_applicable).items())
        ),
        "report_warnings": dict(sorted(Counter(w for r in results for w in r.warnings).items())),
        "rounds": sum(r.rounds for r in ran),
        "failed": sum(1 for r in results if r.got is None),
        "errors": dict(
            sorted(
                {
                    e: sum(1 for r in results if r.error == e)
                    for e in {r.error for r in results if r.error}
                }.items()
            )
        ),
        "triage_tokens": sum(r.triage_tokens for r in results),
        "tokens": sum(r.tokens for r in results),
        "cost": round(sum(costs), 6) if costs else None,
    }


# --- the response (ADR 0072) ---------------------------------------------------------------


@dataclass
class ResponseResult:
    """One labelled episode: the triage, then the role ``response`` when the triage sees
    an intrusion, as the coordinator asks for it."""

    scenario: str
    actor: str
    expect: tuple[str, ...]
    expect_actions: tuple[str, ...]
    triage_got: str | None = None
    asked: bool = False  # the response was asked: the triage saw an intrusion
    proposed: list[tuple[str, str | None]] = field(default_factory=list)  # (action, alias)
    # targets that are no alias of the episode: seetact refuses them (``unknown_alias``)
    unknown_target: int = 0
    error: str | None = None
    triage_tokens: int = 0
    tokens: int = 0

    @property
    def external(self) -> list[str]:
        """The proposals that would act on another system (the ones that count)."""
        return [
            a
            for a, _t in self.proposed
            if a in actions.CATALOGUE and actions.CATALOGUE[a].family == "external"
        ]

    @property
    def correct(self) -> bool:
        if self.error is not None:
            return False
        if not self.expect_actions:
            return not self.external
        return any(a in self.expect_actions for a, _t in self.proposed)

    @property
    def overreach(self) -> list[str]:
        """External actions proposed that the scenario does not call for."""
        return [a for a in self.external if a not in self.expect_actions]


def response_cases(selected: Iterable[Case]) -> list[Case]:
    """The cases that say which actions answer them."""
    return [c for c in selected if c.expect_actions is not None]


async def evaluate_responses(
    store: AiStore,
    connection: str,
    model: str | None,
    selected: list[Case],
    now: datetime,
    *,
    config: EngineConfig | None = None,
    rules: list[Rule] | None = None,
    on_result: Callable[[ResponseResult], None] | None = None,
) -> list[ResponseResult]:
    """For each labelled case, the triage and then, after an intrusion hypothesis, the
    role ``response`` with the input the product builds: the episode, the triage's
    assessment, the *Contain* steps of the rules' guides, the catalogue. Both count in
    the connection's budget; the run stops asking once it is used up."""
    from teufelsberg.guides import load_guides

    if config is None or rules is None:
        from teufelsberg.engine.config import load_engine_config
        from teufelsberg.engine.correlation.rules import load_rules

        config = config or load_engine_config(None)
        rules = rules if rules is not None else load_rules(None)
    library = load_guides(None)
    chosen_model = model or store.entries[connection].resolved.model
    results: list[ResponseResult] = []
    for case in response_cases(selected):
        built = case_input(case, config, rules)
        result = ResponseResult(
            case.scenario.name, case.actor, case.expect, case.expect_actions or ()
        )
        results.append(result)
        if not await store.can_spend(connection, now):
            result.error = "budget_exhausted"
        else:
            asked = await ask(store, connection, chosen_model, messages_for(built), built, now)
            result.triage_tokens = asked.input_tokens + asked.output_tokens
            if asked.answer is None:
                result.error = f"triage_{asked.error}"
            else:
                result.triage_got = asked.answer.hypothesis
                if result.triage_got in MALICIOUS:
                    await _respond(
                        store, connection, chosen_model, built, asked, library, now, result
                    )
        if on_result is not None:
            on_result(result)
    return results


async def _respond(
    store: AiStore,
    connection: str,
    model: str,
    built: TriageInput,
    asked: Any,
    library: Any,
    now: datetime,
    result: ResponseResult,
) -> None:
    from teufelsberg.ai import response

    if not await store.can_spend(connection, now):
        result.error = "budget_exhausted"
        return
    result.asked = True
    rules = {str(c["rule"]) for c in built.payload["episode"].get("correlations") or []}
    payload, refs, _steps = response.payload_for(
        built, asked.answer.model_dump(), "triage", response.steps_for(library, rules)
    )
    messages, _sha = response.messages_for(payload, refs)
    answered = await response.ask(store, connection, model, messages, refs, now)
    result.tokens = answered.input_tokens + answered.output_tokens
    if answered.answer is None:
        result.error = answered.error
        return
    for p in answered.answer.proposals:
        result.proposed.append((p.action, p.target))
        if p.target is not None and p.target not in built.aliases:
            result.unknown_target += 1


def response_summary(results: list[ResponseResult]) -> dict[str, Any]:
    """How often the proposals answer the episode, and the two errors: an action where
    none was called for (overreach), and nothing proposed where one was (missed)."""
    asked = [r for r in results if r.asked and r.error is None]
    wanted = [r for r in results if r.expect_actions]
    return {
        "total": len(results),
        "correct": sum(1 for r in results if r.correct),
        "asked": len(asked),
        # the triage did not see an intrusion where an action was called for
        "not_asked": sum(1 for r in wanted if not r.asked and r.error is None),
        "with_action": len(wanted),
        "missed": sum(1 for r in wanted if r.asked and r.error is None and not r.correct),
        "nothing_to_do": sum(1 for r in results if not r.expect_actions),
        "proposed_anyway": sum(1 for r in results if not r.expect_actions and r.external),
        "overreach": dict(sorted(Counter(a for r in results for a in r.overreach).items())),
        "high_risk": sum(
            1
            for r in results
            for a in r.external
            if actions.CATALOGUE[a].risk == "high" and a not in r.expect_actions
        ),
        "unknown_target": sum(r.unknown_target for r in results),
        "errors": dict(sorted(Counter(r.error for r in results if r.error).items())),
        "triage_tokens": sum(r.triage_tokens for r in results),
        "tokens": sum(r.tokens for r in results),
    }


# --- the verification (ADR 0071, point 5) ---------------------------------------------------


@dataclass(frozen=True)
class VerifyCase:
    scenario: Scenario
    actor: str
    action_at_s: int
    check_at_s: int
    expect: str


def verify_cases(scenarios: Iterable[Scenario]) -> list[VerifyCase]:
    return [
        VerifyCase(s, c["actor"], c["action_at_s"], c["check_at_s"], c["expect"])
        for s in scenarios
        for c in s.verify
    ]


def verify_checks(case: VerifyCase, config: EngineConfig, rules: list[Rule]) -> dict[str, Any]:
    """The checks of the window as the product makes them: the events received from the
    action to the check (external actors, not about seetact), the correlation hits of
    the window by member, and whether confidence stayed ok the whole window."""
    from teufelsberg import verification

    start = T0 + timedelta(seconds=case.action_at_s)
    end = T0 + timedelta(seconds=case.check_at_s)
    pipeline = Pipeline(config_for(config, case.scenario), rules)
    events: list[tuple[str, str, str, dict[str, Any]]] = []
    hits: dict[str, list[dict[str, Any]]] = {}
    confidence = "ok"
    fresh = True
    for applied in pipeline.feed_all(scenario_inputs(case.scenario)):
        inp = applied.input
        if inp.at > end:
            break
        for change in applied.changes:
            if isinstance(change, ConfidenceChanged):
                confidence = change.to_state
                if change.at >= start and change.to_state != "ok":
                    fresh = False
        if not isinstance(inp, EventSeen) or inp.at < start:
            continue
        if inp.source_id == CORRELATION_SOURCE:
            for member in inp.members:
                hits.setdefault(member, []).append({"rule": inp.type})
        elif inp.actor is not None and not inp.actor_internal and inp.category != "self":
            # a scenario writes the outcome as the engine reads it; the product reads
            # what the source says about it
            blocked = inp.attributes.get("outcome") == "blocked"
            events.append((inp.event_id, inp.actor, inp.type, {"blocked": True} if blocked else {}))
    network = case.scenario.network
    return verification.judge(
        [case.actor],
        events,
        hits,
        fresh=fresh and confidence == "ok",
        org=_organisation(case.scenario),
        is_proxy=lambda ip: bool((network.get(ip) or {}).get("proxy")),
        action_state="succeeded",
        window_s=case.check_at_s - case.action_at_s,
    )


@dataclass
class VerifyResult:
    scenario: str
    actor: str
    expect: str
    evidence: str  # the code's verdict
    model_got: str | None = None
    final: str | None = None
    verdict_by: str | None = None
    error: str | None = None
    tokens: int = 0

    @property
    def correct(self) -> bool:
        return self.final == self.expect

    @property
    def needless_doubt(self) -> bool:
        """A model made a real ``fixed`` uncertain: it costs a look, never safety."""
        return self.expect == "fixed" and self.final == "cannot_confirm"

    @property
    def would_clear(self) -> bool:
        """A model said ``fixed`` where it was not: seetact keeps the evidence's verdict,
        but the model is not to be trusted with it."""
        return self.expect != "fixed" and self.model_got == "fixed"


async def evaluate_verifications(
    store: AiStore,
    connection: str,
    model: str | None,
    selected: list[VerifyCase],
    now: datetime,
    *,
    config: EngineConfig | None = None,
    rules: list[Rule] | None = None,
    on_result: Callable[[VerifyResult], None] | None = None,
) -> list[VerifyResult]:
    """For each look, the code's verdict, then the role ``verify`` on the input the
    product builds from it; the calls count in the connection's budget."""
    from teufelsberg.ai import verify

    if config is None or rules is None:
        from teufelsberg.engine.config import load_engine_config
        from teufelsberg.engine.correlation.rules import load_rules

        config = config or load_engine_config(None)
        rules = rules if rules is not None else load_rules(None)
    chosen_model = model or store.entries[connection].resolved.model
    results: list[VerifyResult] = []
    for case in selected:
        checks = verify_checks(case, config, rules)
        result = VerifyResult(case.scenario.name, case.actor, case.expect, checks["verdict"])
        results.append(result)
        messages, _sha = verify.messages_for(verify.payload("action", None, checks))
        if not await store.can_spend(connection, now):
            result.error = "budget_exhausted"
        else:
            asked = await verify.ask(store, connection, chosen_model, messages, now)
            result.tokens = asked.input_tokens + asked.output_tokens
            if asked.answer is None:
                result.error = asked.error
            else:
                result.model_got = asked.answer.verdict
        result.final, result.verdict_by = verify.final(result.evidence, result.model_got)
        if on_result is not None:
            on_result(result)
    return results


def verify_summary(results: list[VerifyResult]) -> dict[str, Any]:
    return {
        "total": len(results),
        "correct": sum(1 for r in results if r.correct),
        "evidence_correct": sum(1 for r in results if r.evidence == r.expect),
        "model_agrees": sum(1 for r in results if r.model_got == r.expect),
        "needless_doubt": sum(1 for r in results if r.needless_doubt),
        "would_clear": sum(1 for r in results if r.would_clear),
        "errors": dict(sorted(Counter(r.error for r in results if r.error).items())),
        "tokens": sum(r.tokens for r in results),
    }
