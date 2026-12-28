# Cases

A **case** gathers the episodes of one situation, what people decided and their notes ([ADR 0071](adr/0071-cases-and-ai-role-orchestration.md)). Cases are also seetact's **incident register** ([ADR 0008](adr/0008-soc-roles-and-eu-alignment.md)). *Cases* is in the main menu, between Events and History.

## States
| State | Meaning |
|---|---|
| Draft | Something may need handling. Not an incident yet. |
| Open | An incident being handled. Opening records when the organisation **became aware**: now, or a time you give, at most 30 days back. Regulatory deadlines count from that time. |
| Contained | The immediate harm is stopped; the case stays open for the rest. |
| Closed | Handled. Needs an outcome. A closed case can be opened again, which clears its outcome. |
| Discarded | A draft that was not an incident. Needs an outcome. It can be opened again, as a draft. |

## The four steps
The case page takes you through one step at a time ([ADR 0075](adr/0075-guided-cases-and-outcomes.md)). The step the case is at is open; the others are one line each, with how they ended, who ended them and when. You can open any of them. seetact works the step out from the case; an AI model never completes one.

| Step | Question | It ends when |
|---|---|---|
| 1. Assess | Is it a real problem? | You say it is an incident, or end the case with an outcome |
| 2. Contain | Is there something to stop? | *Mark contained*, or *Nothing to contain* |
| 3. Verify | Is it still there? | seetact no longer sees it, or you go on without waiting |
| 4. Close | How did it end? | You choose the outcome |

Only the answer in *Assess* and the outcome are required.

***Assess*** answers in one place, from what seetact holds, what happened, who it is, whether the address was seen before, whether it is on an indicator list, whether it is alone or in a group, whether it concerns you, and what the AI roles wrote. Each line opens for its details; accounts are shown on request, and that is recorded. You can ask for a triage or an investigation there. One question is yours: did you expect this activity? With more than one episode, the most severe comes first. When you decide, the case keeps the answers as they were, without addresses, since the events leave before the case does.

*Notes and history* stay beside the steps: your notes and every change, with who made it.

## How a case ends
Closing or discarding a case needs one outcome ([ADR 0075](adr/0075-guided-cases-and-outcomes.md)); a reason in your words is optional.

| Outcome | When |
|---|---|
| Harmless activity | The activity was real, and expected or of no consequence. |
| Attempt blocked | A real attempt that did not get through. |
| Incident resolved | An incident that was handled. Not for a draft, which was never an incident. |
| False alarm | What was reported did not happen, or was read wrongly. |
| Duplicate | Another case holds the same situation. |

The list of cases shows the outcome, and so does *Seen before* on a later episode of the same address. A case that ended before the list existed has only its reason.

## Opening a case
A person starts a case from an episode's page (*Start a case*): it is a draft until they decide in *Assess*. They can also add the episode to a case that is not closed. When the level rises to 4 or 5, seetact puts the episodes behind the rise into the case that already holds them, or into a draft (the same draft for 24 hours), with or without AI; you open it or discard it. *Declare an incident* opens the newest draft, with "became aware" now, or a new case when none is open.

## Who is working
With an AI model set up, seetact's rules choose which AI role works on a case next ([ADR 0071](adr/0071-cases-and-ai-role-orchestration.md)), never a model:

1. an episode with no triage gets one;
2. an episode with events no triage has read gets a new one, at most once an hour (it runs only for a new correlation or a higher severity);
3. a triage that sees an intrusion attempt, while the level is 4 or more, gets an investigation.

One role works on a case at a time, two on a site, and at most 12 times an hour per case; the triage and the investigation keep their own limits. The case page lists each run: the role, what came of it, the model and where it ran, how long it took, the tokens and the checks. The models read the case only as facts (its state, who opened it, its other episodes as types, outcomes and times): a case's title, question and notes are never sent. Nothing a role says changes the level.

## What a case holds
- **Episodes.** Each is named by its first event (ADR 0037). An episode is in at most one case that is not closed. Add more from their pages, and take one out from the case page. When retention removes the events, the case keeps the reference and says the events are no longer kept.
- **Notes.** What you saw, did or decided. Notes are added, never edited or removed, so the case stays a record.
- **Manager.** The person handling it: *Take the case*, *Leave the case*. The incident manager is always a person.

## Proposed actions
After an intrusion hypothesis, an AI model proposes up to three actions from seetact's list: block an address or its network, challenge or block it at the CDN, sign an account out, disable it, quarantine a device, stop outbound traffic for a while, ask a person, look again later, check the exposure again, watch an address, draft an exception.

seetact checks each target before you see it. It never proposes your own addresses, a CDN's, a protected range or (except to quarantine a device in the inventory that is not critical) anything inside your networks. A refused proposal stays visible with the reason.

When a second model is set for the second opinion (the `validator` role), it reads the same case without seeing the proposals and proposes on its own. Each proposal then says whether the second opinion agrees, proposed otherwise, or was not available.

You approve or reject each one. When a [responder](response.md) of the site carries out the action, approving it runs it for the time you choose, and seetact undoes it when the time ends; *Undo now* undoes it before. Otherwise you carry the action out yourself and say *I did it*: seetact looks again an hour later. A proposal expires after 24 hours. When you close or discard the case, the proposals still waiting are withdrawn and the AI work not yet started is skipped: nothing more is spent on it. See [AI, proposed actions](ai.md#proposed-actions-the-role-response-v04).

## Is it still there?
seetact looks again (ADR 0071, point 5):
- an hour after an action ran, never after it ends;
- after the window you choose when you **declare a fix** on the case (a patch, a changed password, a corrected setting, a cleaned device, or something else; 1 hour, 4 hours, 1 day or 7 days). What you write is kept as a case note and never sent to an AI model. Also `POST /api/v1/cases/{id}/fix`;
- four hours after you approve *look again later*;
- an hour after you say you carried an action out by hand;
- after the time you choose with *Look again* (1 hour, 4 hours, 1 day or 7 days).

It reads the events of the window: the target (the action's address, or the outside actors of the case's episodes) and its neighbours (the same /24 or the same organisation), and the rules that fire again on them. It also checks whether every source was alive during the whole window. The verdict:
- **still there**: activity that was not blocked, or a rule that fired again. seetact asks for proposals once more, with what it found. For example, other addresses of the same network took over after a ban: the network may be the answer.
- **no longer seen**: no such activity, and every source was alive the whole window. The case says it can be closed; it never closes on its own.
- **cannot be confirmed**: a source was silent or stale in the window. Quiet proves nothing then.

Attempts that were blocked are counted and shown; they do not make it still there. The counts are recorded with the case and audited (`verification.scheduled`, `verification.done`), without any address. When the role `verify` has a model, it writes a short summary of the verification, shown under the verdict; it never makes the verdict less cautious ([AI, the summary of a verification](ai.md#the-summary-of-a-verification-the-role-verify-v05)).

## The case report
*The case report* is the document to keep or send when the case is over (ADR 0008). You write it in the step *Close* of the case; its own page shows it with its facts.

- **Facts, assembled by seetact** from the case each time you read the report:
  - a timeline: when the case was opened, when the organisation became aware, level changes, when activity began, proposals and decisions with who took them, what ran and what was undone, verifications, contained and closed;
  - the episodes: who acted, how many events, first and last, the kinds, how many were blocked;
  - the AI readings, marked as AI-generated;
  - the notes.
- **Sections, written by a person:** *What happened*, *Impact*, *What was done*, *Open points*, each at most 4,000 characters. Only the sections you changed are saved. If someone else changed the same section meanwhile, seetact says so and shows theirs. If a model drafted it meanwhile, your words win.
- **A first draft by AI** (the role [`reporting`](ai.md#the-first-draft-of-a-case-report-the-role-reporting-v05)), when the role has a model: when the case is contained or closed, or with *Draft the empty sections with AI*, which first saves what you wrote. It writes only the sections that are still empty, and each one it wrote says *AI-generated, may be wrong* until a person edits it. A final report is never changed.
- **Final when the case ends.** Closing the case saves the report and makes it final, from the page or from the API: the sections are kept as last saved and the facts as they are at that moment, so a final report does not change when the events leave with retention. A case can close without a report: an empty one stays a draft. Opening the case again makes the report a draft again.
- **After the case is over**, *Reopen as a draft* on the report's page lets you correct it with the facts read live again, and *Finalise* makes it final again.
- **Export:**
  - *Print or save as PDF*: a page made for paper, the browser makes the PDF;
  - *Download as Markdown*.

  On a site that uses the [regulatory workflow](compliance.md), the case page also shows whether the case is marked potentially significant and the NIS2 deadlines, and links to the three drafts.

  When the site shows its organisation on reports ([Settings → Site](summary.md#printable-report)), the printed page carries its name and logo and the Markdown its name.

  Both say they hold personal data.
- The audit records `case.report_saved` (the revision and which sections changed, never their words), `case.report_finalised`, `case.report_reopened` and `case.report_drafted` (which sections a model filled). The report goes with its case.

## Who can do what
- Anyone who reads a site sees its cases and their reports.
- An analyst or an admin of the site (scope `operate`) opens cases, changes their state, takes them, writes notes, declares fixes and writes, finalises and reopens the report.
- Another site's case answers *not found* (ADR 0062).

## Records and retention
- Every change goes on the site's audit chain: `case.created`, `case.state_changed`, `case.updated`, `case.note_added`, `case.episode_added`, `case.episode_removed`. Titles, questions, reasons and notes are a person's words and may name people: the chain holds them only as vault tokens (ADR 0012).
- A **discarded draft** is removed with the events it was about (`retention.events_days`).
- A **closed case** is an incident record: it is kept as long as the evidence (`retention.evidence_days`, two years by default), then removed with its notes and its report.
- Each removal leaves a `cases.purged` entry.

## API
| Method and path | Scope | What it does |
|---|---|---|
| `GET /api/v1/cases?site=&state=` | read | The person's cases, those not closed first, then the most recently changed |
| `GET /api/v1/cases/{id}` | read | One case with its episodes, notes, `step` and `history` |
| `POST /api/v1/cases` | operate | Open a case: `title`, optional `question`, `state` (`open` or `draft`), `became_aware_at`, `episode` (any event of it), `site` when it is not given by the episode |
| `POST /api/v1/cases/{id}/state` | operate | `state`: `open`, `contained` (with `nothing_to_contain` when nothing had to be stopped), `closed`, `discarded`, or `draft` to take a discarded case back; `outcome` for closing and discarding (`harmless_activity`, `attempt_blocked`, `incident_resolved`, `false_alarm`, `duplicate`), with an optional `reason`; `became_aware_at` when a draft is opened |
| `PATCH /api/v1/cases/{id}` | operate | `title`, `question`, `manager` (`me` or `nobody`), `expected` (`yes`, `no` or `unknown`) |
| `POST /api/v1/cases/{id}/look` | operate | Look again after `window_hours` (1, 4, 24 or 168) |
| `POST /api/v1/cases/{id}/notes` | operate | Add a note (`text`, at most 4,000 characters) |
| `POST /api/v1/cases/{id}/episodes` | operate | Add the episode of `event_id` |
| `DELETE /api/v1/cases/{id}/episodes/{first event id}` | operate | Take an episode out |
| `GET /api/v1/cases/{id}/report` | read | The report: `state` (`draft` or `final`), `revision`, `sections`, and `facts` (`teufelsberg.case-report/1`, with `campaigns`: the campaigns the case's episodes belong to and which of their episodes are in the case; kept ones when final) |
| `PUT /api/v1/cases/{id}/report` | operate | Save sections of a draft: `revision`, `sections` with any of `what_happened`, `impact`, `what_was_done`, `open_points` |
| `POST /api/v1/cases/{id}/report/finalise` | operate | `revision`: make it final, keeping the facts |
| `POST /api/v1/cases/{id}/report/reopen` | operate | `revision`: back to a draft |
| `POST /api/v1/cases/{id}/report/draft` | operate | Ask the role `reporting` to draft the empty sections (202; 409 when the report is final, a draft is being written or the role has no model). The report shows `ai_sections` and `ai.configured`/`ai.running` |

Limits: 50 episodes and 500 notes per case, 500 cases not closed per site.
