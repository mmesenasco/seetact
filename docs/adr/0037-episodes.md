# ADR 0037 — Episodes: events grouped by actor when read

- Status: Accepted
- Date: 2026-11-26
- Amended: 2026-12-25, by the time events happened, and who saw them (see "Amendment: one fact, several tools")
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Relates to: [ADR 0013](0013-product-boundaries.md), [ADR 0019](0019-correlation-engine.md), [ADR 0022](0022-alert-level-scoring-model.md)

## Context
The shadow run of 0.1.0-rc1 shows the event list dominated by internet scanners: one address tries four or five scenarios against the reverse proxy within a minute or two and leaves. Each scenario is its own event, so one visit fills four or five rows, and the few events that matter scroll away. Ingest dedup does not help: it merges identical events (same type, same target), not the different findings of one visit.

A correlation rule cannot do this job. Every hit is a signal that weighs on the level (ADR 0019, 0022): a "scanner burst" rule would raise the level for background noise, and would change the level during the shadow run.

## Decision
- **An episode is a reading of the events, not a record.** Events of one site with the same actor, each within **15 minutes** of the previous one, form an episode. Source, type and target may differ. An event without an actor is an episode of its own.
- **Computed when read, never stored.** No table, no change at ingest, nothing in the engine: the alert level, dedup, correlation and retention are untouched. The grouping runs over a bounded window (24 hours by default, at most 5 000 events); when a bound cuts the data the answer says so (`truncated`), and an episode at the edge of the window says it may have started earlier or continue later.
- **What an episode shows:** actor, first and last time, events, types, targets, sources, the highest severity, how many events were dismissed, the correlation patterns any of its events were part of, and an outcome where **not blocked wins**: `blocked` only when every event was reported blocked, `not_blocked` as soon as one was, unknown otherwise.
- **API first:** `GET /api/v1/episodes` (scope `read`), with the filters of `/api/v1/events`. The Events page and the overview show episodes by default; every single event stays one click away.
- **Identity:** an episode's id is derived from its first event. It is stable for links while the window holds that event; nothing refers to it durably.

## Amendment: one fact, several tools (2026-12-25)
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

Several tools report the same visit, each with its own delay and its own words.

1. **By when it happened.** The 15 minutes run between the times the events happened, as their tools say, not the times they arrived. A tool's time is used only when it can be believed: not after the arrival, nor more than a day before it. Otherwise the arrival stands. A list says when an event arrived late.
2. **The name does not change.** An episode is named by the first of its events to *arrive*. An event that arrives later and happened earlier joins it without renaming it, so cases and AI readings keep their episode.
3. **Who saw it.** `seen_by` lists the tools, each with what it says became of the visit. A source that can only watch says `seen` (ADR 0076).
4. **One outcome.** *Blocked* when every tool that could stop it says so, whatever a watching tool saw. *Not blocked* as soon as one that could stop it says so. Between different addresses shown together (ADR 0070) a block of one never speaks for another.
5. **A bench.** `tests/data/correlation_bench.yaml` holds labelled activity of several tools. Two facts joined is an error the tests refuse; one fact left apart may only become rarer. In doubt, apart.

## Consequences
- The lists read as visits, not as findings: four or five times shorter in the shadow run.
- Episodes are the natural unit for later work: dismissing a whole visit, notifications per visit, the AI triage. If any of them needs durable ids (linking to an incident), episodes become a stored record by a new ADR.
- The 15-minute gap is a constant for now; it becomes a setting only if use shows the need.
