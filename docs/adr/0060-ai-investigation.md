# ADR 0060 — AI investigation: rounds of read-only checks on seetact's own data

- Status: Accepted
- Date: 2026-12-10
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: [ADR 0047](0047-ai-triage.md) (point 1: the roles in use)
- Amended: 2026-12-13 (point 1: the same events again after a change of connection, model or location); amended by [ADR 0071](0071-cases-and-ai-role-orchestration.md) (an investigation may start on its own)

## Context
ADR 0008 maps the tier-2 analyst to the AI role `investigation`, and ADR 0009 declares it. The triage of ADR 0047 reads one bounded input and recommends; its answers grow generic when what would settle the case is outside the episode. Examples are the address's longer history, the asset behind a host, what the exposure check saw, or when a list started naming an address. Growing the triage input would raise the cost of every call and still guess what the model needs.

## Decision
1. **Role and start.** An investigation runs on the `investigation` role. In v0.3 it starts only at a person's request (scope `admin`), on an episode that has a successful triage. There is at most one running per episode, and a new one only once the episode has new events, or when the connection, the model or the location differs from the last investigation's (amendment of 2026-12-13). The role inherits the default model unless a person assigns one (ADR 0009).
2. **Rounds.** Each call goes through `teufelsberg.ai` with the existing `complete(messages, schema)`, with no provider-specific tool calling. The answer is either a request for checks (at most 4 a round) or the final report.
   - **Limits:** at most 4 rounds, 12 checks and about 60,000 tokens per investigation; the connection's monthly budget; an hourly limit per site.
   - Reaching a limit forces the final round, and the report says so.
3. **Checks.** A closed catalogue of read-only queries on data seetact already holds, scoped to the site:
   - actor and target history;
   - account activity, for identity sources only;
   - asset, exposure and intel;
   - correlations;
   - related actors;
   - vulnerability.

   Parameters are aliases and closed values, never free text. Windows are up to 90 days and never past the site's retention: a result says how many days it covers. Results are bounded in rows and bytes and use the investigation's aliases. A value new to the investigation gets the next alias. An unknown check, alias or parameter comes back as an error result and counts towards the limits. Checks never call a third party, change state or search raw logs (ADR 0013).
4. **Report.** The report holds:
   - a timeline;
   - a hypothesis from the triage's set, with its confidence;
   - evidence items, each citing an event or a check that exists;
   - unknowns and questions for a person;
   - next steps that reference response guides (ADR 0043);
   - `would_propose` from the closed set.

   It contains no links. It is checked like a triage answer, and an invalid answer is retried once.
5. **Records.** The `ai_triage` table records the investigation with role `investigation`, so retention, the triage API and `seetact ai audit` cover it. A table `ai_check` holds each check run: round, name, parameters as aliases, the result as sent, rows and latency. The evidence chain gets an `ai.investigation` entry with hashes only. `seetact ai audit` also reads check results.
6. **Unchanged.** The following stay as in v0.2:
   - the level and the confidence never depend on an investigation;
   - nothing is acted on (ADR 0002, 0048);
   - no clear address, host or account name is sent to a provider (ADR 0012, 0047);
   - investigations stay out of notifications, the digest, the live display and exports;
   - the validator, when assigned, reads the final report blind, as for the triage.

## Consequences
- The model chooses what seetact reads, within a closed, read-only, site-scoped catalogue. The threat model adds this, together with budget exhaustion through many rounds.
- A record of what was checked and why lets a person follow the reasoning, and lets `seetact ai eval --role investigation` score the checks asked as well as the hypothesis.
- An automatic start after an intrusion triage at level 4 or 5, lookups in third-party services, and the `reporting` and `postmortem` roles each need a later decision.

## Implementation note (2026-12-12): the evaluation
`seetact ai eval NAME --role investigation` runs, for each labelled episode of the shipped scenarios, the triage and then the investigation from its answer. The rounds are one function shared with the product (`investigation.conduct`), so the evaluation measures the same loop, limits and checks. The checks read a `CheckSource`: the product passes its runtime, the evaluation a temporary SQLite database built from the scenario (`ai/eval_world.py`: replayed events, `history`, correlation hits, inventory with its addresses and host names, `assets`), removed after each episode; the instance's database only records the budget's usage. Labels may name the checks that should change the reading; the summary compares the investigation with the triage on the same episodes (correct, `unknown`, false alarms, missed), with the share of wanted checks asked, rounds, tokens and cost. Four episodes are labelled with checks so far: `exploit_unowned_product` (both), `open_proxy_probe` (the background one) and `research_scanner`.

## Amendment (2026-12-13): the same events again, elsewhere
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

**Context.** On the reference installation, a Mistral connection ran on the provider's global endpoint, with no commitment on where inference runs. Once it was moved to the European endpoint, the episode could not be investigated again to compare: point 1 allowed a new investigation only once the episode had new events.

**Decision.**
1. A new investigation of the same events is allowed when the first model of the role (point 1: the investigation role, or the triage's) differs from the last investigation of the episode in its connection, its model or its location. The model compared is the one asked for, kept with the investigation, not the name the provider answers with (an alias such as `-latest` would otherwise always differ).
2. The page offers it as *Investigate again*, with what changed (for example "Where inference runs changed: Global → Europe (EU/EFTA)") and what the last investigation of these events cost in tokens. The API takes the same request; with nothing changed it still answers 409.
3. The other limits are unchanged: one running per episode, the hourly limit per site, the scope `operate` and the connection's budget.
4. When an episode has more than one investigation, the page lists them side by side (when, model and connection, where inference ran, the hypothesis, tokens); the newest stays open and the older ones fold.

**Consequences.** Moving a connection, or trying another model, can be compared on a real episode at the cost of one investigation. A person cannot repeat the same investigation for nothing: something must have changed, and the hourly limit still holds.

## Amendment (2026-12-14): automatic start
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

Point 1 gains a second start: inside a case, the coordinator of [ADR 0071](0071-cases-and-ai-role-orchestration.md) starts an investigation after a triage with an intrusion hypothesis while the level is 4 or more. The limits of point 2, the hourly limit per site and the connection's budget apply unchanged, and an automatic investigation counts in them like one a person asked for.

## Amendment (2026-12-31): evidence that cites what does not exist
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

**Context.** One wrong reference, repeated in the retry, discarded a whole investigation, with checks that had run and evidence that was right.

**Decision.** Point 4 changes for references only. The retry names the events and the checks a report may cite. When the retry errs again, the evidence with the wrong reference is left out, the rest of the report is kept, and a note on the page says what was left out. A report with no valid evidence is still discarded, and so is one with a link or outside the schema.

**Consequences.** A person reads a report whose evidence all exists, and knows when something is missing from it. The summary may still rest on what was left out: the note is there to say so.
