# ADR 0043 — Response guides: what to do now, and whom to call

- Status: Accepted
- Date: 2026-11-29
- Amended: 2026-12-01, steps with a condition and a guide for level 2 (see "Amendment: conditions and level 2")
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Relates to: [ADR 0002](0002-product-scope-and-v0.1.md), [ADR 0007](0007-actions-and-approval.md), [ADR 0019](0019-correlation-engine.md), [ADR 0028](0028-business-grade-outputs.md), [ADR 0031](0031-runtime-settings.md), [ADR 0037](0037-episodes.md)

## Context
seetact says what is happening (the level, the event, the rule that fired, the episode) but not what to do next. A small organisation without a SOC stops exactly there: the alarm arrives, and nobody knows which first steps are safe, what can wait, and when to call someone.

v0.1 performs no write actions on external systems and makes no AI calls (ADR 0002). Responses with approval come later (ADR 0007), and so does the Incidents register (`docs/design/ui-ia.md`). A guide must therefore be useful as plain, fixed text that a person follows by hand, and it must not promise any compliance outcome (ADR 0016, points still in force).

## Decision
1. **A guide is a short card with three parts.**
   - **First** (the first fifteen minutes): how to check whether it is real, using what seetact already shows.
   - **Contain**: what to do by hand in your own tools.
   - **Escalate**: when to stop and call someone, and which contact role to call.

   Each part holds at most six steps of at most 300 characters each, written as plain text (no HTML, no Markdown). Links are allowed only as `https://` URLs in a separate field.
2. **Steps are generic.** They name the kind of tool ("block the address on the firewall", "isolate the computer in your endpoint protection"), never one vendor's menus. They stay true whatever is connected, and nobody has to maintain them for twenty vendors.
3. **What a guide applies to, most specific first.**
   - A correlation rule, by id.
   - Otherwise an event category (`authentication`, `network`, `malware`, `vulnerability`, `honeypot`, `system`).
   - Otherwise the level (one fallback guide per level from 3 up; from 2 up since the amendment below).
   - When data is missing or stale, a dedicated guide ("check your sources") applies. Silence is not safety: a blind spot also gets a "what to do now".
4. **Guides are files.**
   - seetact ships a library of guides in YAML under `guides/`, next to the rules. Every shipped correlation rule has a guide, and a test enforces it.
   - An installation can add guides, or replace a shipped one with the same id, in a directory set in the configuration (`guides.directory`). These files are loaded at start and validated like rules.
   - An invalid file is reported and skipped, and the shipped guide stays in use.
5. **Where guides appear.**
   - On the event page and the episode page, under "What to do now".
   - On the level card when the level is 3 or higher.
   - On the rule's row in Settings → Rules.
   - In notifications of a level change: the first two or three "First" steps, the contact to call, and a link to the full guide.
6. **Contacts live in the site profile.**
   - Settings → Site gains an "Incident contacts" block: up to ten entries per site.
   - Each entry has a role, a name, a phone number, an e-mail and when to reach them, for example "office hours" or "24/7".
   - The roles are fixed: internal IT, managed service provider, national CSIRT, insurer, management, legal, other. A guide names roles, never people, and seetact shows the contacts of the event's site for those roles.
   - Contacts are personal data of the organisation's staff and partners. They are stored in the runtime settings only, never in evidence. The audit records that the contacts changed and by whom, without the values. Removing an entry deletes it.
7. **Language.**
   - The shipped guides are in English. Their texts are marked for translation: an extraction step reads them into the catalogue, and the page translates them when shown.
   - Guides written by an installation are shown as written.
8. **Out of scope.**
   - No ticking off steps and no "who did what": that belongs to the Incidents register.
   - No AI writing or tailoring a guide.
   - No compliance wording. A guide may say "if your organisation has notification duties, the time to notify may start now", never "this makes you compliant".
   - Vendor-specific instructions are excluded as well (point 2).

## Consequences
- The step from "the level went up" to "this is what I do" no longer depends on the reader's experience.
- The "Contain" steps become the first draft of the action catalogue: when responses with approval arrive (ADR 0007), each step that an actuator can perform turns into a proposed action, and the guide links to it.
- Every new correlation rule now needs its guide in the same PR, and a test enforces it.
- The site profile carries personal data for the first time. The site page and the export must treat it as such: contacts are never exported with events and never written to logs.
- Notifications get longer by a few lines, and only for a level change to 3 or higher.

## Amendment: conditions and level 2 (2026-12-01)
9. **A step may depend on a fact of the event.**
   - In a rule or category guide, a step in any part can be written as `{if: <condition>, text: ...}`. It is shown on the event page only when the event meets the condition, in the place it has in the list.
   - The conditions are a fixed list, read from normalized fields only, never free expressions:
     - `decoy_credential`: the event's `decoy_credential` attribute is true;
     - `actor_inside` and `actor_outside`: the event has an actor, inside or outside the site's networks;
     - `asset_ot`: the site's own side of the event (the actor when internal, else the target) is in the site's OT networks;
     - `asset_exposed`: that side is bound to an inventory item declared reachable from the internet.
   - A fact that is not known is not met. Conditional steps therefore only add care. Each part keeps one to six base steps that stand on their own, so a guide without facts is still complete. Silence is not safety: a missing fact must never take a step away.
   - Each part holds at most four conditional steps.
   - Level and missing-data guides are never shown for one event, so they cannot hold conditional steps.
   - Where no event is shown (the guide page, the level card), the conditional steps appear after the base steps, each with its condition ("If the machine is industrial (OT): ..."). Notifications carry the base steps only.
10. **Level 2 has a guide.** It says what is worth knowing, that no action is needed now, and when to worry instead, because over-reaction is the twin risk of under-reaction. It appears on the level card and on its page. Notifications still carry a guide only for a rise to 3 or higher.
