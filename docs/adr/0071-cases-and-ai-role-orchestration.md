# ADR 0071 — Cases and AI role orchestration

- Status: Accepted
- Date: 2026-12-14
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: [ADR 0008](0008-soc-roles-and-eu-alignment.md) (the incident register's states), [ADR 0047](0047-ai-triage.md) and [ADR 0060](0060-ai-investigation.md) (an investigation may start on its own)
- Relates to: [ADR 0007](0007-actions-and-approval.md), [ADR 0009](0009-ai-integration.md), [ADR 0012](0012-evidence-integrity-and-personal-data.md), [ADR 0016](0016-commercial-stance-deferred.md), [ADR 0037](0037-episodes.md), [ADR 0043](0043-response-guides.md), [ADR 0048](0048-bounded-ai-autonomy.md), [ADR 0062](0062-roles-and-site-access.md), [ADR 0072](0072-response-actions-and-actuators.md)

## Context
seetact has three AI roles. Each one starts on its own:
- the triage, automatic at level 4 or 5 or on request;
- the validator, after the triage;
- the investigation, on request.

Nothing ties their answers together or decides what should happen next. The roles ADR 0008 lists for response, verification, reporting and lessons learned have no place to work. ADR 0008 also calls for an incident register, which the core does not have yet (ADR 0016 keeps it in the core).

Agentic offensive frameworks show both a working shape and the speed defenders face. ARTEX was published in July 2026 and is now used by attackers too. It splits the work into:
- a goals agent that frames the objective;
- an event-driven planner that dispatches small units of work;
- workers that each run one unit and write results to a shared graph;
- a main agent that talks with the person;
- a retester;
- a gate that holds risky calls for approval.

Its runs act in bursts of seconds and change address minutes after a block. seetact takes the shape and keeps the decisions deterministic: no model decides what runs, what it costs, or what is a fact.

## Decision
1. **The case is the unit of work.**
   - **States.** One table holds cases and incidents: `draft` → `open` → `contained` → `closed`, or `draft` → `discarded`.
   - **Who opens one.** A person opens a case from an episode or from scratch. seetact opens a `draft` when the level rises to 4 or 5, with the episodes of that rise.
   - **From draft to incident.** A draft becomes an incident only when a person opens it and gives the time the organisation became aware, which starts the regulatory clocks (ADR 0008).
   - **Scope.** An episode belongs to at most one case that is not closed or discarded.
   - **Ownership.** The incident manager is always a person.
2. **A deterministic coordinator, woken by changes.** A case wakes on:
   - new events in its episodes;
   - a correlation on the same aliases;
   - a change of the site's level;
   - a task that finished;
   - a person's note;
   - an action that expired;
   - a verification that falls due.
   
   On each wake the coordinator dispatches tasks from a fixed table, which is data in the code. A wake that dispatches nothing leaves the case idle. A model may suggest the next task from the closed list of task types; the code decides whether it runs.
3. **Tasks.** A task is one run of one role on one case. It has a closed type, the role's answer schema and limits:
   - at most one task per case and two per site at a time;
   - at most 12 wakes that dispatch something per case per hour;
   - a budget per role on top of the connection's budget (ADR 0047).
   
   A task that cannot run says why on the case: budget, limit, location not allowed, no model. Silence never reads as "nothing to do". A person can run a held task by hand, within the connection's budget.
4. **Facts and claims.**
   - **Facts.** A fact enters a case only from an event or from a check result (ADR 0060), with its source.
   - **Claims.** What a model writes is a claim with citations. A claim never becomes a fact and never wakes the case in a way its task did not foresee.
   - **Case memory.** Each task starts a fresh session with a bounded `case` block built by code (at most 8 KB): the question, the facts, the open hypotheses, people's last decisions, the active actions and the tasks done, all in aliases.
5. **Roles.** Besides `triage`, `validator` and `investigation`:
   - `response` proposes actions from the catalogue of ADR 0072, with aliases as targets. It reads the investigation and the response guides (ADR 0043). It has its own models and budget, like every role.
   - `verify` says *still present*, *fixed* or *cannot confirm* after an action or a fix that a person declared. *Fixed* holds only on deterministic evidence: a check, no events in a window, a new exposure check. A model alone closes nothing.
   - `reporting` writes the case report and regulatory drafts. Nothing is ever submitted (ADR 0008).
   - `postmortem` writes tuning suggestions after closing (exceptions, rules, inventory, guides), which a person applies.
   - `desk` answers a person's questions on a case and passes their notes to the coordinator. It never acts.
   - `lead` frames a new case (question, scope) and suggests the next task when the case is idle.
   
   Every role follows ADR 0009 and 0047: models configured per role, aliases only, validated schemas, budgets, allowed locations per site, the audit with hashes in the evidence chain. The validator reads blind the answers that lead to a decision: triage, investigation, response and verification.
6. **What seetact does on its own at level 4 or 5.**
   - It opens a draft case.
   - It runs the triage (unchanged).
   - It starts an investigation after a triage with an intrusion hypothesis, within ADR 0060's limits (amends ADR 0060 point 1).
   - It asks `response` for proposals.
   
   Response actions run without a person only when the site has enabled autonomy and the action is inside the envelope a person set in advance (ADR 0048, ADR 0072). Autonomy is off by default.
7. **Unchanged.**
   - The level and the confidence never depend on any role.
   - No clear address, host or account name is sent to a provider.
   - Actions follow ADR 0007 and 0048 through ADR 0072.
   - seetact observes the networks it watches: it does not scan or attack, and its checks read only its own data (ADR 0013, 0060).
   - Cases, tasks and their records follow the site's access (ADR 0062). A discarded draft is removed with the events it was about; a closed case is an incident record and is kept as long as the evidence (`evidence_days`). The events a case cites follow their own retention: the case keeps the reference.

## Consequences
- The SOC roles of ADR 0008 get a place to work. A shared record shows what each role did, with which model, for how long and at what cost; a person can follow it and an auditor can check it.
- An attacker who floods events cannot drive AI spending past a case's and a site's limits, nor turn a model's words into facts.
- Every user gets the incident register. The regulatory layer reads it and stays separable (ADR 0016).
- More roles mean more calls. The limits per case and per role, and the running cost on the case's page, keep this visible.
- The table of wakes is code, so a change to what runs when is a reviewed change with tests, not a prompt.
