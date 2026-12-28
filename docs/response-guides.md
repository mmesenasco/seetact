# Response guides

A response guide tells a person what to do when seetact raises something, and whom to call (ADR 0043). It is fixed text that people follow by hand: seetact runs in observe-only mode and performs none of the steps itself.

## What a guide holds
- **First:** how to check, in the first fifteen minutes, whether it is real, with what seetact already shows.
- **Contain:** what to do by hand in your own tools. The steps are generic ("block the address on the firewall"), never one vendor's menus.
- **Call someone when:** the conditions to escalate, and the roles to call.

Roles are fixed: internal IT, managed service provider, national CSIRT, insurer, management, legal, other. A guide names roles, never people. The people come from **Settings → Site → Incident contacts**, one list per site.

## Which guide applies
The most specific one wins:
1. the guide of the correlation rule that fired;
2. otherwise, the guide of the event's category (authentication, network, malware, vulnerability, honeypot, system, and `self` for actions on seetact itself, ADR 0065);
3. otherwise, the guide of the level, for levels 2, 3, 4 and 5. The level-2 guide says what is worth knowing, that nothing needs doing now, and when to worry instead.

A separate guide covers missing or stale data. Silence is not safety: a blind spot also has a "what to do now".

## Where guides appear
- on the event page, under "What to do now";
- on the Overview's level card, from level 2, or when data is missing;
- in an episode with a correlation;
- in Settings → Rules, next to each rule;
- in level and confidence notifications: the first three steps, the roles to call (with the contacts, if the channel includes personal data), and a link to the guide's page;
- over the API: `GET /api/v1/guides` and `GET /api/v1/guides/{id}?site=` (scope `read`).

## Steps that depend on the event
In a rule or category guide, a step can apply only when the event carries a fact:

```yaml
contain:
  - Stop the address if nobody can explain the activity.
  - if: actor_outside
    text: Block the address on the firewall.
  - if: asset_ot
    text: "Do not unplug the machine: isolate it on the firewall."
```

| Condition | Met when |
| --- | --- |
| `decoy_credential` | a decoy credential was used (`decoy_credential` attribute) |
| `actor_inside` | the event's actor is inside your networks |
| `actor_outside` | the event's actor is outside your networks |
| `asset_ot` | your side of the event (the actor if internal, else the target) is in the site's `ot_networks` |
| `asset_exposed` | your side is bound to an inventory item marked `exposed` |

On the event page the steps whose condition the event meets appear in place. On the guide page and the level card, which show no event, they follow the base steps with their condition in front. Notifications carry the base steps only.

The rules:
- a part keeps one to six steps without a condition, and at most four with one;
- a step with a condition adds care, never removes it: the base steps must hold when no fact is known, because an unknown fact is not met;
- level and missing-data guides have no conditional steps, since they are never shown for one event.

## Your own guides
Put `*.yaml` files in a directory and point `guides.directory` to it. A guide for a rule that is not loaded (renamed or removed) is reported in the log as `guide_rule_unknown`; CI fails when a shipped guide points to a rule that does not exist. A file with the id of a shipped guide replaces it; a new id adds a guide. Files are read at start. A file that does not validate is reported in the log (`guide_file_skipped`) and skipped, and the shipped guide stays in use.

```yaml
id: guide.level.4                  # guide. followed by lower-case letters, digits, ., _ or -
applies_to:
  level: 4                         # exactly one of: rule, category, level (2-5), data: missing
title: Our own level 4 plan        # up to 120 characters, no full stop
summary: Call the duty phone first.
first:                             # 1 to 6 steps, up to 300 characters each
  - "Call the duty phone: it is staffed around the clock."
contain:
  - Follow the duty officer's instructions.
escalate:
  when: [Always.]
  call: [management, msp]          # roles, each once
links:                             # optional, https only, up to 5
  - https://intranet.example.com/incident-plan
```

Write each step in quotes when it contains `: `, or YAML reads it as a key. Texts are plain: no HTML, no Markdown. Your guides are shown as written; the shipped ones are translated with the rest of the interface.

## Writing good steps
Guides are the part of seetact people read most, under stress, so their wording is held to a standard like the code:
- Short sentences. Start each step with a verb in the imperative, and say what to look at and where.
- No courtesy conditionals ("you may want to consider"): say what to do.
- No term that the glossary does not explain.
- Prefer steps that keep evidence: isolate a machine rather than switch it off or wipe it.
- Say when to stop and call someone; do not promise that following the guide makes an organisation compliant with anything.
