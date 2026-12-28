# ADR 0072 — Response actions: catalogue, target resolution and actuators

- Status: Accepted
- Date: 2026-12-14
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amended: 2026-12-14, a proposal still waiting when its case ends is `withdrawn` (see "Amendment: a case that ends")
- Amends: [ADR 0007](0007-actions-and-approval.md) (internal hosts as targets of isolation; the catalogue), [ADR 0048](0048-bounded-ai-autonomy.md) (when autonomy ships)
- Relates to: [ADR 0002](0002-product-scope-and-v0.1.md), [ADR 0006](0006-plugin-model.md), [ADR 0012](0012-evidence-integrity-and-personal-data.md), [ADR 0014](0014-plugin-api-boundary.md), [ADR 0020](0020-runtime-managed-sources-and-credentials.md), [ADR 0025](0025-cyber-resilience-act-posture.md), [ADR 0038](0038-scoped-exceptions.md), [ADR 0043](0043-response-guides.md), [ADR 0057](0057-site-public-addresses.md), [ADR 0058](0058-exposure-check.md), [ADR 0070](0070-network-context.md), [ADR 0071](0071-cases-and-ai-role-orchestration.md)

## Context
ADR 0007 sets the lifecycle and policy of actions, and ADR 0048 the bounded autonomy. Neither names the actions, says how a model's choice of target becomes a real value, or says what an actuator must declare. The triage records a `would_propose` from seven fixed values; ADR 0071 adds a `response` role that proposes actions in a case.

Attacks driven by agents act in seconds and switch address minutes after a block. A single address blocked after a person wakes up arrives late. The response needs actions on networks, accounts and hosts as well, each with tight bounds, and a choice made by a person in advance for the cases where nobody answers.

## Decision
1. **Two families of actions.**
   - **Internal** (no write outside seetact, always available):
     - `ask_person`: a question to a person, with a notification;
     - `schedule_verification`;
     - `recheck_exposure`: a new exposure check of one of the site's public addresses (ADR 0058), within its budget;
     - `watch_address`: follow an alias in the case for 7 days;
     - `propose_exception`: a draft scoped exception (ADR 0038) that a person saves.
   - **External**: performed by an actuator, which declares for each action its id, parameter schema, risk, reversibility and undo, default and maximum TTL, and blast radius (ADR 0007).
2. **Catalogue v1.**

   | Action | Actuators | Target | Risk | Undo | Default / max TTL | Autonomy (ADR 0048) |
   |---|---|---|---|---|---|---|
   | `block_address` | CrowdSec (decision `ban`), FortiGate (banned list), OPNsense (alias) | an outside address | low | delete the decision or entry | 4 h / 24 h | allowed |
   | `block_network` | CrowdSec (range), OPNsense (alias) | the /24 or /48 of an outside address | medium | as above | 1 h / 4 h | not yet: medium risk (ADR 0048 point 2); proposed only when a neighbour of an address already blocked in the case resumes the same activity within the block (ADR 0070), at most 2 per case, never a whole AS |
   | `challenge_address`, `block_address_edge` | Cloudflare (IP access rule) | an outside address | low | delete the rule | 4 h / 24 h | allowed |
   | `revoke_sessions` | Microsoft 365 | an account | medium | none needed: the account signs in again | — | not yet: medium risk (ADR 0048 point 2) |
   | `disable_account` | Microsoft 365 | an account | high | enable the account | until a person enables it | **never** |
   | `quarantine_host` | OPNsense (a quarantine alias the person created, used by their block rules), FortiGate (banned list) | an internal host | high | remove from the alias or list | 1 h / 24 h | **never** |
   | `egress_stop` | OPNsense or FortiGate (enable a block rule or policy the person created and left disabled) | the site's outbound traffic | high | disable the rule again | 30 min / 4 h | **never** |

   - `isolate_host` (an EDR), `reset_credentials` and `patch_or_update` stay steps of the response guides, shown to a person, until an actuator can perform them.
   - The triage's `would_propose` keeps its seven values for compatibility; `response` proposes from the catalogue of the actuators the site has enabled, plus the internal actions.
   - An action no enabled actuator offers can still be proposed, as a step for a person.
   - **Prepared by the person.** For `quarantine_host` and `egress_stop`, the person prepares the firewall: the quarantine alias, or the disabled emergency rule with its own exceptions (management, seetact, backups). seetact only fills the alias or switches the rule. It never writes rules of its own.
   - **`egress_stop` cuts seetact too.** It can cut seetact's own link to its AI providers and notification channels, so its proposal says so, and the undo runs at the TTL from seetact's local timer even if nothing else answers.
3. **Targets: aliases from the model, values from the code.**
   - **Resolution.** The model names aliases (`ip-3`, `host-2`, `account-1`). The code resolves them from the case's alias book, which never leaves seetact.
   - **Never a target:**
     - the site's public addresses (ADR 0057);
     - CDN and proxy ranges (ADR 0070): blocking them takes the site down;
     - the address the approving person connects from;
     - seetact's host and its upstreams (AI providers, feeds, notification channels);
     - the firewall and the actuator's own management addresses;
     - every entry of the protected list (ADR 0007).
   - **Internal hosts** (amends ADR 0007, which protected the whole LAN) are targets of `quarantine_host` only. They must be in the site's inventory (ADR 0027), not marked critical, and not in an OT zone. Every other action refuses an internal target.
   - **Research scanners** (ADR 0070) may be blocked; the proposal says what they are.
   - **Bounds.** The TTL, the actuator and the blast radius come from the code, inside the action's declaration and the site's policy, never from the model.
   - **Refusals.** A proposal whose target fails a check is refused and recorded with the reason, so the evaluation counts it.
4. **Lifecycle and policy** stay as in ADR 0007: `proposed` → `approved` | `rejected` | `expired` → `executing` → `succeeded` | `failed` → `reverted`. Every transition goes into the audit with its author. The matrix *level × risk* → `suggest` | `require_approval` | `auto` defaults to `suggest`.
   - **No actuator connected.** Proposals can be approved or rejected, and the decision is recorded and nothing runs. The page says so: "Nothing is done: no responder is connected." It is the observation ADR 0048 point 6 describes.
   - **With an actuator.** An approval runs the action. A rejection or an expiry ends the proposal.
5. **Actuators.**
   - **Plugin role.** An actuator is a plugin role (ADR 0006). It receives approved requests and reports results through `PluginContext` (ADR 0014) and never reads the database or the vault.
   - **Credentials.** Write credentials are separate from read credentials, stored like other source credentials (ADR 0020), and off until a person enables the actuator.
   - **Execution guarantees:**
     - idempotent execution, with a dry-run mode;
     - a global kill switch;
     - hourly caps per site and per action;
     - the undo at the TTL, from seetact's timer even when the target system also expires the entry itself.
   - **First actuator: CrowdSec.** A machine dedicated to seetact logs in to the Local API, creates an alert that carries the decision, and deletes the decision for the undo. CrowdSec's own allowlist is never bypassed. Then FortiGate, OPNsense, Cloudflare and Microsoft 365, each with its own write credential and guide.
6. **Autonomy ships with the first actuator** (amends ADR 0048's consequence that nothing ships before an actuator exists).
   - **Off by default.** It is experimental, per site and per action, and only for the actions marked *allowed* in the catalogue: low risk, reversible and time-bound, as ADR 0048 requires. Opening it to a medium-risk action (`block_network`, `revoke_sessions`) is a later decision, taken on what the recorded decisions show.
   - **Conditions.** Every condition of ADR 0048 holds:
     - the envelope a person set in advance;
     - two keys: level 4 or more from the engine with a correlation behind it, and an independent validator that agrees;
     - the caps and the kill switch;
     - the undo;
     - the notification with *Undo*.
   - **Regulatory reading.** The release that ships the first actuator follows the reading of ADR 0048 (AI Act) and the posture of ADR 0025 (CRA).
7. **Evidence.** Every proposal, decision, execution, result and undo goes into the audit and the hash chain, with values as vault tokens only (ADR 0012). An action carries the case, the task, the model and the validator behind it.

## Consequences
- The model can choose among a few declared actions on aliases. It cannot choose a value, widen a blast radius or reach a protected target. The worst prompt injection yields a proposal a check refuses, or an action inside bounds a person set.
- Network, account and host actions give a response that keeps pace with an agent that switches address. The riskiest ones stay with a person, and the firewall pieces they need are prepared by the person, not written by seetact.
- Before any actuator exists, recorded decisions measure how often people agree with the proposals.
- Each actuator brings a write credential and a guide. The threat model adds the theft of those credentials, a blocked CDN or own address, and a stopped egress that also silences seetact.

## Amendment: a case that ends (2026-12-14)
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

When a case is closed or discarded, nothing stays waiting on it:
- every proposal nobody has decided on becomes `withdrawn`, a final state next to `approved`, `rejected` and `expired` (point 4). It is audited as `proposal.withdrawn`, and a decision on it is refused;
- its tasks not yet run are skipped with the reason `case_ended`. An investigation or a response queued for it is not asked, so nothing is spent. A response that was already answering when the case ended is recorded, but no proposal comes of it.

Decisions already taken stay as they are. Opening the case again brings nothing back: new proposals come only from a new assessment. The triage of an episode is the episode's own (ADR 0047) and still runs.

## Amendment: an action carried out by hand (2026-12-23)
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

A proposal gets one more final state, `done`: a person carried the action out where no actuator does ([ADR 0075](0075-guided-cases-and-outcomes.md), point 7). It is recorded as `proposal.done` with who and when, nothing runs, and seetact looks again an hour later.
