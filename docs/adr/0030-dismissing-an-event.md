# ADR 0030 — Dismissing an event as a test or a false positive

- Status: Accepted
- Date: 2026-11-24
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: [ADR 0022](0022-alert-level-scoring-model.md) (a human input that removes a signal)

## Context
On the test instance, an administrator's own SSH test against a decoy raised the level to 4. That reaction was correct, but the level then had to wait for the trigger to expire (24 h) and for the dwell time. The only human input that lowers the level today is the acknowledgement of level 5.

Every installation will meet this situation: a test of a new decoy, a technician running a scan, an IDS rule firing on known traffic. If people cannot say "that was us", they learn to ignore the level, and that is worse than any false positive.

The allowlist (ADR 0022) covers recurring known sources, such as a vulnerability scanner. It does not cover one-off events.

## Decision
1. **Dismiss an event.**
   - **Who:** an admin (scope `admin`).
   - **What it needs:** a reason category (`test`, `false_positive`, `authorized_activity`) and a free-text reason.
   - **Where:** the event page and `POST /api/v1/events/{id}/dismiss`.
   - **Optional scope:** every event from the same actor on the same source in a window around it (default ±1 h), so a test run of several events is one decision.
2. **Effect on the level.**
   - The engine receives an input `EventDismissed`. Like every input, it is logged and replayable (ADR 0005).
   - The engine removes:
     - the signals of the dismissed events;
     - the triggers they fired;
     - correlation signals whose members include them.
   - The level is then recomputed at once, without waiting for the dwell. A person's decision that a cause was not real is not the score noise that hysteresis protects against.
   - The reason template is `level.fall.dismissed`, and the explanation names the events and the reason.
   - **Level 5 is unchanged:** it still needs its acknowledgement (ADR 0022). Dismissing cannot bypass the latch.
   - **Confidence is never affected:** dismissing an event says nothing about whether a source is reporting.
3. **Nothing is deleted.**
   - The event, its raw body and its history stay.
   - The event is marked as dismissed (when, by whom, category, reason), and the UI shows it.
   - The level and confidence changes already on the evidence chain are untouched.
   - An audit record (hash-chained, personal data as vault tokens) holds the decision.
4. **Visible to the team.** A level change caused by a dismissal is notified like any other (ADR 0028), with the reason, so a dismissal by one admin is never silent for the others.
5. **No undo in v0.1.** A mistaken dismissal is corrected by acting on the next real event. An undo, which needs re-adding signals at their decayed value, is left for later.
6. **Repeated dismissals of the same source and actor** lead the UI to suggest the allowlist instead. *Amended by [ADR 0038](0038-scoped-exceptions.md): the UI suggests a scoped exception.*

## Clarifications (2026-11-24, after review)
These follow from the decision above; they are written down so nobody has to infer them.
- **A dismissal acts from its time on, never backwards.** It is an engine input with its own time. The level changes already on the evidence chain stay as they were, and replay reproduces the same history because the dismissal is in the input log at its own position. Past explanations in the History still name the event, marked *dismissed* with the time, so nobody wonders why it is there.
- **The dismissal is evidence in its own right:** one `event.dismissed` audit entry on the site's chain, with the category, the events and correlations it removed, and the reason.
- **Who and why are personal data of the staff (ADR 0012).**
  - *Who:* the evidence, the level change (`reason_params.by`) and the event row hold the user ID, never the login. The login is looked up only to display it.
  - *Why:* the reason is free text a person wrote and may name people. The evidence holds it as a vault token (kind `note`), erased like other vault values; the copy on the event row is operational data and goes with the event's retention.
  - *A person who leaves* is erased with `teufelsberg user erase --login X`: their login, password, tokens, sessions and the vault values of that login are gone, the user ID stays, and pages say "a person" where the login was. The chain still verifies.

## Consequences
- People can correct the level in seconds, with a trace, instead of waiting a day or learning to ignore it.
- An attacker with admin rights could dismiss real events. The audit trail and the notification make that visible; it is no worse than retiring a source, which admins can already do.
- The engine gains one input kind and one reason template. Replay and the scenario bench cover them.
- The scenario bench gains a case: a decoy test is dismissed, the level falls at once, and a later real hit is still level 4.
