# ADR 0038 — Scoped exceptions for known actors

- Status: Accepted
- Date: 2026-11-26
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: [ADR 0022](0022-alert-level-scoring-model.md) (direct triggers and the scanner allowlist), [ADR 0030](0030-dismissing-an-event.md) (point 6)
- Relates to: [ADR 0012](0012-evidence-integrity-and-personal-data.md), [ADR 0037](0037-episodes.md)

## Context
On the test instance, one `GET /index.html` from the home router to a decoy raised the level from 1 to 4. Most likely it was the router identifying devices after the decoy's host reconnected. It will happen again at every reconnection. Monitoring probes, network access control and inventory tools do the same kind of thing.

Neither existing tool fits:
- **Dismissing (ADR 0030)** handles one occurrence. Done again and again, it trains people to dismiss without reading.
- **The scanner allowlist (ADR 0022)** excludes a whole address from every canary and IDS trigger. For a router or a monitoring host, that makes the decoy blind to exactly the device an attacker would most like to take over.

What is missing is a narrow, recorded decision: *this* address doing *this* to *this* decoy is expected; anything else from it still counts.

## Decision
1. **An exception is narrow.** It has:
   - a site and a source, both required;
   - an actor, required. On a `deception` source it is one address (a /32 or /128), never a network. Networks are allowed only for other source classes;
   - one or more event types, matched exactly; there are no prefixes or wildcards;
   - a target, optional; when set, only events on that target match;
   - a reason, required (free text, as for a dismissal);
   - an expiry, required, at most **180 days** ahead. An exception can be renewed, which sets a new expiry within the same limit.
2. **Effect.** A matching event is stored and shown as usual, with an *expected* badge. It produces no signal, fires no trigger and feeds no correlation. Every other event from the same actor counts normally: another type, another target (when one is set) or another source.
3. **Never exceptable.** An event with `decoy_credential` set, and an event mapped to a late ATT&CK tactic (`engine.late_tactics`), always count, whatever exception matches them. The API refuses an exception whose types can only produce such events.
4. **Engine inputs.** `ExceptionAdded`, `ExceptionRemoved` and `ExceptionExpired` are engine inputs, logged and replayable like every other (ADR 0005). They act from their time on, never backwards. Signals and triggers already in force stay: to clear the event that prompted the exception, dismiss it (ADR 0030).
5. **Who.** Only an admin (scope `admin`) adds, renews or removes an exception. The API is under `/api/v1/sites/{site}/exceptions`. In the UI, an event page offers *Expect this from this address*, and Settings → Exceptions lists them.
6. **Visible to the team.**
   - Each change is an audit entry (`exception.added`, `exception.renewed`, `exception.removed`, `exception.expired`) and a notification (ADR 0028).
   - Every exception shows how many events it matched and when it last matched.
   - The Overview warns 7 days before an exception expires.
7. **Silence is not safety.** Expected events still count for the source's freshness: the source is reporting. They never improve the outcome of an episode (ADR 0037): an episode made only of expected events has an unknown outcome, and an episode that mixes expected and other events is judged on the other events.
8. **Personal data (ADR 0012).** The actor's address is configuration chosen by a person. It is kept in clear in the exception table for as long as the exception lives, even beyond the event retention, and deleted when the exception is removed or expires. On the evidence chain, the actor and the reason appear only as vault tokens, and the reason is staff personal data like a dismissal's.
9. **The scanner allowlist stays** for real scanners, which touch everything by design. For one-off known activity, exceptions replace it: after two dismissals for the same source and actor, the event page suggests an exception instead of the allowlist (amends ADR 0030, point 6).

## Consequences
- A known device that touches a decoy in a known way no longer raises the level every time, and the decoy still reacts to anything else that device does.
- Every exception has an owner, a reason and an end date. Nothing is excepted forever, and the expiry warning makes renewal a conscious decision.
- The direct trigger "any canary interaction ⇒ 4" in ADR 0022 now reads "any canary interaction, except internal scanners on the allowlist and events matching an exception ⇒ 4".
- A new table and migration, engine inputs with snapshot and replay support, an API, a Settings page and the *expected* badge in lists and episodes (implemented separately).
- An address in an exception is kept longer than events are. This is deliberate and documented, and it ends with the exception.
