# ADR 0019 — Correlation engine

- Status: Accepted
- Date: 2026-11-22
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Extends: ADR 0005, ADR 0013
- Amended: 2026-11-26, a pattern repeated within its window refreshes its hit (see "Amendment: one attack, one hit")
- Amended: 2026-11-26, `asset` and `zone` fields, rules built on other rules' hits, a memory budget (see "Amendment: asset, zone, chains and a memory budget")

## Context
ADR 0013 puts "correlation rules that drive the level" in scope, and ADR 0005 scores signals, but nothing defines how patterns across events (a probe followed by a successful login, the same source hitting the honeypot and CrowdSec, one user logging in from many addresses) become signals. Most sources already emit alerts rather than raw logs, so the value is in turning many alerts into few meaningful ones.

Options reviewed:
- **Generic CEP engines** (Esper, Flink CEP, Siddhi, OpenCEP): incompatible licenses (Esper is GPL), JVM-sized for small hardware, or research-grade.
- **pySigma:** parses and converts Sigma rules to SIEM queries; does not evaluate event streams; LGPL (case by case under ADR 0010).
- **RSigma** (Rust, MIT): a real streaming Sigma evaluator with correlation support, usable as a sidecar. Young, and aimed at raw-log detection, which ADR 0013 keeps out of scope.
- **SigmaHQ rule set** (DRL 1.1): commercial use allowed with author attribution in views that show matches; mostly Windows endpoint rules, of little use for current sources.

None of the engines knows the constraints that matter here: `received_at` time base, bounded attacker-influenced state, deterministic replay, explanations feeding the level.

## Decision
- **Built in-house**, in Python, as part of the core between normalization and the level engine. It consumes normalized events and emits **signals** (ADR 0005) with `rule_id`s in a `corr.` namespace; it never sets the level and never evaluates raw logs.
- **Rule format: the Sigma correlation specification, restricted subset.** Supported types: `event_count`, `value_count`, `temporal`, `temporal_ordered`, with `group-by`, `timespan` and threshold conditions. Base rules are Sigma detection blocks over **normalized fields only** (category, type, source, actor, target, attributes keys), with a restricted modifier set: equality, `contains`, `startswith`, `endswith`, `cidr`, numeric comparisons. No regular-expression modifier (ReDoS, ADR 0017). Unsupported constructs are rejected at load time, never ignored.
- **Time base:** windows and ordering use `received_at` plus the per-instance sequence number, as the level engine does. `observed_at` is attacker-influenced and is used for display only. Polled sources with ingestion delay are a documented limitation of `temporal_ordered`, not a reason to trust source clocks.
- **Bounded state:** per rule, a cap on distinct group keys and on entries per window. Hitting a cap emits a dedicated signal (`corr.state_saturated`) and degrades confidence; overflow is never dropped silently ("silence is not safety").
- **Persistence and replay:** window state is operational data, snapshotted to the database so restarts do not open a blind window, and covered by signal retention. Replay of recorded events with the same `config_version` yields identical correlation signals; the replay tool runs correlations and level together.
- **Explainability and personal data:** each correlation signal stores the contributing event IDs and rule ID like any signal. Group keys and values that reach evidence (`level_change.reason_params`) are vault tokens only (ADR 0012).
- **Rules shipped:** Teufelsberg's own correlation rules for its supported sources, written and licensed by the project. No SigmaHQ rules are bundled for now; if third-party DRL rules are ever shipped or imported, the UI shows the rule author wherever a match is shown.
- **Interoperability:** because rules are Sigma, they can be exported for the customer's SIEM (ADR 0013). If raw-log detection is ever needed (e.g. Microsoft 365 audit logs), an external evaluator such as RSigma may run out of process behind the plugin boundary (ADR 0014, 0017), after revisiting ADR 0013.

## Consequences
- One more deterministic, testable core component; no new runtime dependency.
- The engine and its rules are project-owned intellectual property: explainable, privacy-aware correlation on a standard rule format, runnable on small hardware.
- Test vectors per correlation type, including saturation and replay equality, are required before the first `corr.` rule ships.
- The Sigma subset is a public contract for rule authors and must be versioned and documented.
- `docs/design/data-model.md` is updated: `observed_at` is no longer used for correlation.

## Amendment: one attack, one hit (2026-11-26)
Measured on the shipped library, the first semantics ("a hit clears its group") did the opposite of what it promised at both ends. A brute force of 200 failures in 33 minutes raised 10 hits, one every 20 failures: ten signals and ten lines of explanation for one attack. A probe followed by two successful sign-ins raised one hit, and the second success left no trace, because the probe had been cleared with the group.

Decision:
- **After a hit, its group stays open for the rule's timespan.** Completing the pattern again within that window **refreshes** the hit instead of raising a new one: an engine input `CorrelationRefreshed` with the hit's id and the events of the repetition. The window then restarts from the repetition. A completion after the window has passed with no repetition is a new hit.
- **What a repetition needs:** count rules (`event_count`, `value_count`) count again from zero after each hit or refresh. Sequence rules (`temporal`, `temporal_ordered`) keep the steps before the completing event, so the same probing followed by another success completes the pattern again.
- **In the level engine** a refresh restarts the decay of the hit's signal (same signal, no new one), holds the triggers the hit fired for longer, and fires the late-tactic trigger when the level is already 4, as a new hit would. A hit that is gone (dismissed, or decayed below the floor) is not brought back: the repetition's own events still count on their own.
- **The window is the rule's timespan**, with no new field in the rule format. A per-rule setting can be added if the measurements ask for it.
- **Traceability:** refreshes are inputs of the log like hits, replay verifies them, and a what-if replay derives them again. An event that took part in a repetition shows the pattern on its page, and dismissing it removes the hit's signal, as for the events of the hit itself (ADR 0030).
- **Bounded state:** open hits are bounded like groups (`max_groups`) and kept in the correlation snapshot; snapshots from before this amendment load without them.

Consequences: one attack is one signal that stays alive while the attack continues, instead of many signals or none. Two properties now hold and are tested with generated attacks: a continuous attack is exactly one hit however long it lasts, and making an attack longer never removes a detection. They are the basis of the robustness tests that follow (metamorphic and adversarial suites).
- **An event delivered twice counts once.** Ingest already merges duplicates, but the correlator no longer relies on it: an event already in a group, or already part of its open hit, changes nothing.

## Amendment: asset, zone, chains and a memory budget (2026-11-26)
A review of the shipped library against the integrations planned for small manufacturers (Wazuh, Microsoft 365, Veeam and ESXi, abuse.ch, a minimal OT preset) found three limits of the language and one of its bounds:
- **No field names the site's own side of an event.** Rules grouped by `target` miss the case where the internal host is the actor: a PC that reaches a command-and-control server is the actor of that connection and the target of the endpoint detection.
- **No field says which part of the network an asset is in**, so a rule cannot single out the OT network.
- **A rule cannot build on another rule's finding.** "A burst of failed sign-ins, then a success from the same actor" needs the burst as a step. Without it, the earlier fix that stopped single failures counting as probing left that pattern uncovered.
- **The state bounds are counts, not memory.** 10 000 groups × 1 000 events per rule allows ten million entries per rule, and windows of days reach the bounds first. Nothing ties them to the memory of the machine.

Decision:
- **`asset`, field catalogue version 1 (additive).** The site's own side of the event: the actor when `actor_internal` is true, otherwise the target. Personal data like `actor` (an address); group values that reach evidence stay vault tokens. Rules about one machine (endpoint detections, sensor state, command-and-control) group by `asset`.
- **`zone`, field catalogue version 1 (additive).** Where the asset is: `ot` when its address is in the site's `ot_networks`, `internal` when it is in `internal_networks`, `unknown` otherwise (a service name the site does not resolve to an address, for instance). The ingest pipeline computes it when the event is received and writes it into the engine input, as it does for `actor_internal`, so a replay reads the zone the event had and gives the same result after the networks change. This does not store zones in the asset table: there they stay computed when read (ADR 0035). `exposed` (from the inventory) is not a zone value yet; it is added when a rule needs it. `unknown` never matches `ot` or `internal`, so a missing address never makes a rule think an asset is safe or out of scope without saying so: a rule that must cover unresolved assets names `unknown` explicitly.
- **Chains.** A rule's `correlation.rules` may name other rules by id (`corr.authentication_failure_burst`) next to its own detections, as the Sigma correlation specification allows. A named rule's hits enter as matches of that step, with the hit's group values as fields. Guards:
  1. **Depth 1.** A chain names base rules only, never another chain.
  2. **No cycles.** A rule that names itself, directly or not, stops the service at startup with one line, like an unknown field. With depth 1 a cycle cannot be built; the check stays for when the depth is raised.
  3. **Hits only, never refreshes.** A long attack is one hit (see "one attack, one hit"), so it cannot amplify the chain above it.
  4. **Group fields must exist on both sides.** A chain groups by fields the named rule groups by, so the hit carries their values; anything else is refused at load time.

  The Sigma export writes the chain as a correlation over the named rules, as the specification defines.
- **A memory budget.** The target for the whole application is a few gigabytes of RAM at worst, so the correlator gets a generous budget: `engine.correlation_memory_budget_mib`, default 1024 MiB **per site**. Each site has its own correlator, so an instance with many sites needs proportionally more. This was decided when the first measurement showed about 510 MiB per site for the shipped library, which a per-instance budget would have limited to two sites. `teufelsberg rules bench --worst-case` fills every loaded rule to its bounds and reports the bytes per group and the total; the startup check measures the same way, on the machine it runs on:
  - **Above the budget, the service does not start.** The loaded rules' worst case for one site must fit in the budget, otherwise the service stops at startup with one line naming the largest rules. The check measures on the machine that runs it, so it holds on a Raspberry Pi as on a server.
  - **Groups keep only what can still complete their pattern.** A newer entry that can do everything an older one could replaces it, so a group holds at most `gte` entries for counts and a handful for sequences, however long a flood lasts. This is what makes the worst case fit: with the old bounds of up to 1 000 entries per group, the library could have needed about 22 GB per site.
  - **At runtime,** reaching a rule's bounds is still a declared saturation that degrades confidence, never a silent drop.

  The count bounds (`max_groups`, `max_events_per_group`) stay as they are; the budget checks that their sum fits the machine.

Consequences:
- Rules about machines work whichever side the machine is on.
- OT rules become possible once a site declares its OT networks.
- The burst-then-success pattern returns as a chain, and the VPN brute-force scenario reaches level 3 again.
- The correlator's memory has a stated ceiling, checked before it is needed instead of discovered in production.
- The field catalogue stays at version 1, because the new fields only add.

## Clarification: occurrences folded by deduplication (2026-11-27)
Ingest deduplication folds repetitions of the same event (same source, type, actor, target, meaning and account) into one row, and raises its `count`. Until now the correlator saw only the first occurrence, so count rules never fired on data that came through ingestion: 20 failed sign-ins from one address in five minutes were one event. Scenarios and rule examples feed the engine directly, which is why they did not show it.

- Each new occurrence now enters the engine input log as `event_repeat` (`EventRepeated`).
- **The correlator** counts it as one more match, with an id of its own (`<event id>#<n>`). Pattern members name the event once.
- **The level engine** ignores it. Deduplication still keeps a repetition from becoming a new signal.
- **"An event delivered twice counts once" is unchanged.** It is about the same event delivered again (the same id), not about distinct occurrences that deduplication folded together.
- At most as many repeats per engine step as the highest count threshold among the loaded rules: more cannot change any count.

## Amendment: the `site` field (2026-11-27)
Ransomware deletes backups and opens virtualization hosts from machines other than the one where it was first detected, so a rule grouped by `asset` or `actor` cannot join the steps.

Decision: **`site`, field catalogue version 1 (additive).** Every event of a site carries the same value. Each site has its own correlator, so grouping by `site` correlates across the whole site and never across two sites. The value is a constant rather than the site id: replays, rule examples and exported rules behave the same on every site. A rule grouped by `site` holds one group in practice; the budget check still counts it at its bounds (about 26 MiB per rule), which errs on the safe side: the shipped library's worst case is about 506 MiB per site. First users: `corr.backup_tampered_after_intrusion` and `corr.hypervisor_opened_after_intrusion`, where an intrusion signal is an event of severity 60 or more from a sensor class (ids, endpoint, identity, edge-detection, deception). Tampering events stay at severity 60–70 on their own: visible, but not enough for level 4 without the intrusion before them.

## Amendment: `known_exploited`, and the CVE normalized (2026-11-30)
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

A rule for initial access needs to know that an exploit attempt aims at a vulnerability the targeted machine really has. The attempt is an event; the vulnerability is a KEV or EUVD match on an inventory item, which no rule can read. The join happens in the core, when the event is received.

Decision:
- **`attributes.cve` is normalized** to `CVE-YYYY-NNNN`. Plugins use `normalize_cve` from the plugin API; Suricata reads it from the rule's `metadata.cve` (ET writes `CVE_2021_44228`), else from the signature text, and keeps a list in `cves` when there are several; FortiGate IPS keeps the first of its list. Anything else is dropped.
- **`attributes.known_exploited`, field catalogue version 1 (additive, boolean).** Set only by the core, never by a plugin (a plugin's own value is removed): the event names a CVE, and its target is bound by a declared address or host name to an inventory item with a KEV or EUVD match for that CVE. `known_exploited_item` carries the item's id for the explanation. The lookup runs only for events that name a CVE; the vulnerability feeds' own events are not marked.
- First user: `corr.exploit_on_known_vulnerable_asset` (initial access, 85), grouped by `asset`. It fires on a blocked attempt as well: the vulnerability is still there.
