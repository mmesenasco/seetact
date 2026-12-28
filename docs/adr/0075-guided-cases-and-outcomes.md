# ADR 0075 — Guided cases: four steps and a closed list of outcomes

- Status: Accepted
- Date: 2026-12-23
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: [ADR 0071](0071-cases-and-ai-role-orchestration.md) (how a case starts and ends), [ADR 0072](0072-response-actions-and-actuators.md) (point 4: an action carried out by hand)
- Relates to: [ADR 0008](0008-soc-roles-and-eu-alignment.md), [ADR 0012](0012-evidence-integrity-and-personal-data.md), [ADR 0060](0060-ai-investigation.md), [ADR 0072](0072-response-actions-and-actuators.md), [ADR 0073](0073-first-party-modules-and-the-regulatory-workflow.md)

## Context
A case page shows everything a case can hold at once. A person who handles a blocked scan and one who handles an intrusion see the same boxes with the same weight, and nothing says which one comes next or what is required.

How a case ended is free text. It cannot be counted, compared or shown in a list, and a later case on the same address cannot say in a word how the earlier one went.

## Decision
1. **Four steps, one at a time.** *Assess*: is it a real problem? *Contain*: does something have to be stopped? *Verify*: is it still there? *Close*: how did it end? Code works out the step from what the case already records: its state, its proposals and actions, its verifications, its outcome. The states of ADR 0071 do not change, and no step is stored. Any step can be opened at any time.
2. **A person moves the case.** An AI role's answer is shown inside the step it helps with. It never completes a step.
3. **A short way out.** From *Assess* a person can end the case at once with an outcome. A draft that ends this way is `discarded`, as before: it was never an incident.
4. **A closed list of outcomes.** Ending a case needs one of:

   | Outcome | When |
   |---|---|
   | `harmless_activity` | The activity was real, and expected or of no consequence |
   | `attempt_blocked` | A real attempt that did not get through |
   | `incident_resolved` | An incident that was handled |
   | `false_alarm` | What was reported did not happen, or was read wrongly |
   | `duplicate` | Another case holds the same situation |

   A draft cannot end as `incident_resolved`. A reason in a person's words becomes optional.
5. **A case started from an episode is a draft.** *Assess* is where a person says whether it is an incident; only then does the organisation "become aware" (ADR 0008). A program can still create an open case.
6. **What a person adds to *Assess*.** Whether they expected the activity (yes, no, don't know). When they decide on a draft, the case keeps what seetact had answered at that moment, one line for each question. Those lines hold counts and the names of lists, products and patterns, never an address: the case outlives its events.
7. **An action done by hand.** When no actuator carries a proposal out, a person can say they did it: the proposal becomes `done`, and seetact looks again an hour later.
8. **A decision can be taken back.** A discarded case can be opened again, as a draft. A case comes back only if no other case that is not over holds one of its episodes.
9. **Opening a case again clears its outcome and reason.** The audit chain keeps both: the outcome as it is, since it is a value of a fixed list, the reason as a vault token (ADR 0012).
10. **Where the outcome goes.** The list of cases, the case, the *Seen before* answer of a later assessment, the case report, and the input of the `reporting` role. A person's reason is never sent to a model.
11. **The report belongs to *Close*.** Its sections are in the same form as the outcome. Ending a case makes a written report final, with the facts as they are then; opening it again makes the report a draft. An empty report never stops a case from closing. A form saves only the sections a person changed: their words win over a draft a model finished meanwhile, and never silently replace another person's.

## Consequences
- Cases can be counted by how they ended, and an earlier case answers a later one in a word.
- A program that closes a case through the API must send `outcome`; `reason` alone is refused.
- A case that ended before this decision has no outcome. It shows its reason, and nothing is guessed from it.
- A new outcome is a change to the code and to this list, not a setting: a list that differs between sites could not be compared.
