# How the alert level is computed

The alert level (1–5) and the confidence state are computed by deterministic rules, with no AI and no external dependency. The model is ADR 0022; this page explains it for operators. Every number below is a default from `src/teufelsberg/engine/default.yaml`, to be tuned with replay in shadow mode.

> Status: the engine runs in the service with correlation, and its input log can be replayed.

## Sources are weighed by class, not by product
Each integration declares what **kind** of source it is. The engine weighs kinds, so a new firewall or EDR plugin fits without changing the model.

| Class | Dimension | Reliability | Half-life | Cap | Examples |
|---|---|---|---|---|---|
| deception | Evidence | A | 72 h | 50 | OpenCanary, Canarytokens |
| ids | Evidence | B | 12 h | 35 | Suricata, firewall IPS |
| endpoint | Evidence | B | 24 h | 40 | Wazuh, ESET, Bitdefender |
| identity | Evidence | B | 24 h | 40 | Microsoft 365 / Entra ID, VPN logins |
| firewall | Evidence | B | 12 h | 30 | FortiGate, SonicWall, Stormshield, OPNsense |
| edge-detection | Evidence | B | 24 h | 20 | CrowdSec |
| cdn | Evidence | B | 12 h | 15 | Cloudflare: a CDN's own security products, upstream of the site |
| vulnerability-feed | Risk | A | 30 d | 25 | CISA KEV, CSAF |
| ioc-feed | Risk | C | 14 d | 15 | your own indicator feeds (ADR 0040) |
| exposure | Risk | B | 3 d | 30 | Exposure check (Shodan or Censys, ADR 0058) |
| metrics | Evidence | B | 2 h | 15 | Prometheus rules |
| generic | Evidence | D | 6 h | 15 | webhook, syslog presets |

A source can override its dimension, reliability and whether it is a critical sensor.

## Two questions, kept apart
- **Risk:** how likely an attack is. It covers external context and posture: vulnerabilities on your products, exposure, threat intelligence not yet seen inside.
- **Evidence:** whether something hostile is happening on your network. It covers canaries, IDS, endpoints, firewalls and identity.

Each event gives one signal:

**score = severity × reliability × credibility × relevance**

The score then halves every half-life, and the signal expires below 1 point. Repeats merged by ingest dedup add nothing.

### What counts as evidence
The level says how far someone got, not how much your tools see ([ADR 0076](adr/0076-reach-and-visibility.md)):
- **An attempt from outside weighs nothing.** Scans, generic exploits and failed sign-ins from the internet are shown and counted, not scored, whatever their number. A pattern made only of attempts is an attempt too. When a pattern shows that someone got in, for example a sign-in that succeeds after a burst of failures, the attempts behind it weigh again.
- **One fact counts once.** An IDS, a firewall, an edge detector and a CDN look at the same traffic. On one machine and for one stage (an attempt that has to do with your site, a sign inside, someone who moves on), the strongest account of each actor stands for all of them. A tool that sees a machine or an account from inside, a decoy or a backup reports another fact.
- **In doubt it counts.** An event that seetact cannot place is never read as an attempt.
- **One machine, one name:** the names and addresses you gave a device (*Settings → Inventory*) are one machine.

*History* says what weighs now and how many attempts were not scored.

A source's total **saturates towards its cap**, so one noisy source cannot raise the level alone. The cap is scaled by the severity of the source's strongest active signal, so a stream of weak signals (failed sign-ins, blocked scans) never weighs as much as one strong one. Evidence is computed per asset (or address), and several assets under attack add a bounded bonus.

## From scores to level
| Evidence ↓ / Risk → | low (< 25) | medium (25–49) | high (≥ 50) |
|---|---|---|---|
| none (< 15) | 1 | 2 | 3 |
| low (15–34) | 2 | 2 | 3 |
| medium (35–59) | 3 | 3 | 4 |
| high (≥ 60) | 4 | 4 | 4 |

- **4 needs corroboration:** two different facts on one machine, for example an exploit seen by the IDS and a new process seen on the server, otherwise 3. Two tools that saw the same traffic are one fact.
- **Risk alone never goes above 3.** A news item or a vulnerability list never wakes the AI.

## Triggers
High-fidelity events impose a minimum level, whatever the score. They match on the event's meaning, not on which tool sent it:

| Trigger | Minimum level |
|---|---|
| any interaction with a deception asset (allowlisted scanners and expected activity excepted) | 4 |
| a decoy credential used | 5 |
| an own address reported compromised | 4 |
| a successful connection to a known command-and-control server | 4 |
| a successful sign-in from an address one of your indicator feeds lists (ADR 0040) | 4 |
| a known-exploited vulnerability on an exposed product | 3 (2 if not exposed) |
| a **critical sensor gone silent** | 2 |
| a late-stage ATT&CK tactic (lateral movement, exfiltration…) while at 4, unless it is only the name of an attempt from outside | 5 |
| an incident declared by a person | 5 |

A trigger fired by a Risk source never exceeds 3.

## Going up and coming down
- **Up at once,** skipping levels if needed.
- **Down one level at a time,** after the scores have stayed at least 20 % below the current band, with no trigger holding the level:
  - 12 h from 4;
  - 24 h from 3;
  - 48 h from 2.
- ***History* says what it is waiting for** (`explanation.way_down` in `GET /api/v1/level`): the time of the next step, the score it has to stay below, the trigger that holds it, or a person.
- **Level 5 stays until a person acknowledges it.** The acknowledgement allows the descent; it never lowers the level below what the inputs justify. A new reason for 5 after the acknowledgement needs a new one.

## Dismissing an event (ADR 0030)
An admin can say an event was not real: a test, a false positive or authorized activity, with a reason. This is done from the event page or with `POST /api/v1/events/{id}/dismiss` and `{"category": "test", "reason": "...", "related": true}`; `related` adds the same address's events on the same source within an hour.
- **What leaves the level:** the events' signals, the triggers they fired and the correlation signals formed with them.
- **No waiting:** the level is recomputed at once, with no dwell (`level.fall.dismissed`).
- **Two exceptions:** level 5 still needs its acknowledgement, and confidence never changes.
- **What stays:** the events are kept, marked as dismissed, and a new occurrence is never folded into them.
- **Traces:** the decision is on the audit chain, with addresses in the reason redacted, and the level change is notified like any other.
- **Repeated dismissals:** when the same address on the same source keeps being dismissed, the page suggests an exception instead.
- **No undo** in v0.1.

## Expected activity: scoped exceptions (ADR 0038)
Some known, harmless activity touches a decoy again and again: a router identifying devices after a reconnection, a monitoring probe, network access control. An admin can say it is expected, narrowly:
- **Terms:** a site, a source, an actor (on a decoy one address, never a network), one or more event types matched exactly, optionally a target, a reason, and an expiry at most 180 days ahead.
- **Effect:** matching events are kept and shown with an *expected* badge, but add no signal, fire no trigger and feed no correlation. Another type, another target (when one is set), another source or another address counts as usual.
- **Never expected:** decoy credentials and late ATT&CK tactics always count, whatever matches them.
- **Forward only:** an exception acts from the moment it is added; dismiss the event that prompted it to clear it from the level.
- **From an event:** an exception acts from now on (ADR 0038), so the event that prompted it would still count. The form's *Mark this event as a false positive too* (ticked by default) also dismisses that event with the same reason (ADR 0030), and the level drops at once; the history keeps two entries, the exception and the dismissal. Untick it to leave the current level as it is.
- **Where:** *Expect this from this address* on the event page, Settings → Exceptions (renew, remove), and `GET|POST /api/v1/sites/{site}/exceptions`, `POST …/{id}/renew` with `{"days": N}`, `DELETE …/{id}`. Changes need `admin`; the list needs `read`.
- **Traces:** each change is an audit entry (`exception.added`, `renewed`, `removed`, `expired`) with the address and the reason as vault tokens, and a notification (`changes: [exception]`). Each exception counts its matches. The Overview warns a week before one expires.
- **Expiry:** at its expiry the exception and its address are deleted; events count again.
- **Episodes:** expected events never make an episode look better: its outcome is judged on the other events, and unknown if all are expected.
- **The scanner allowlist** (`scanner_allowlist`) stays for real scanners, which touch everything by design.

Scenario `router_probes_decoy` shows the whole behaviour.

## Requested host names (ADR 0022, amended)
Some sources report the host name a client asked for, such as CrowdSec's `target_fqdn` (the HTTP Host header). Anyone can send any name, so it is a target only when the site recognises it:
- under one of the site's `domains` (subdomains included), or
- a host name the inventory knows.

Otherwise the event keeps the name as an unverified *requested host*, has no target, and its signal weighs on the source rather than on the name: ten invented names do not make ten entities. The proxy's default host (requests to its bare address or with an unknown name) is never a target. Until a site declares its domains (Settings → Site, or `sites[].domains` in the configuration file), names are kept as before and the Overview asks for them.

**The site's own public addresses** (ADR 0057). A site with fixed addresses from its provider can list them (Settings → Site, `sites[].public_addresses`, or `PUT /api/v1/sites/{site}/settings/public_addresses`; at most 16, only addresses routed on the internet, blocks up to /24 or /48). An event whose outside actor is one of them is marked *from your own public address*: it is not matched against the indicator lists as an attacker, it does not count as an attack on the live display, and its explanation says so. The mark is the core's: a plugin cannot set it.

## Calibration after the first start
For the first 24 hours (up to 72 if conditions are missing) the level is shown as *calibrating* and scores alone cannot raise it above 3. Triggers stay active: an attack in the first hours still raises the level to 4 or 5.

## Confidence
- **ok:** every active source is fresh, or has just been added and has not reported yet.
- **degraded:** at least one source is stale or failing.
- **unknown:** no source is fresh, or the engine itself fell behind.

A source just added (or re-enabled) is `pending` until its first sign of life. It has not had its chance to report yet, so it does not count as silent and adds no line to the history. If its expected interval passes from when it was added without a sign of life, it turns `stale` and degrades the confidence like any other. A site whose sources are all `pending`, as at the first start, has no fresh source: `unknown`.

A silent source never makes the level look calmer: it lowers confidence, and a critical sensor also raises the level to at least 2.

## Every change explains itself
Each level change records:
- the matrix cell, the Risk and Evidence scores and the corroborating sources;
- the triggers;
- the contributions: first the events of the triggers in force (`cause: true`), kept however weak, then the 20 strongest signals. Each has its source, class, entity and `entity_role` (`actor`, `target` or `source`: the entity is the target, or the actor when there is none), `decayed` (the signal's own points) and `weight` (what it adds after its source's cap, on the same entity for evidence: the capped total shared in proportion to its points);
- the neutral values used where an input is not available yet (for example credibility 0.5, relevance of a vulnerability match 0.35);
- the configuration version.

Addresses and usernames reach the evidence chain only as vault tokens.

The History page shows a trigger rise with its **cause** first, always visible: the trigger, its event (source, type, from whom, on what) and a link to it, read from the explanation kept with the change. Everything else that counted is the context, folded below. In the tables, *From* is the actor, *On* the target, *Signal score* the signal's own points and *Counted* its share after the cap. Changes recorded before causes were kept show the contribution of the trigger's class as the *probable cause*.

## In the running service
- **API.**
  - `GET /api/v1/level[?site=]` (scope `read`) gives the current level, confidence, calibrating flag and the live explanation.
  - `GET /api/v1/level/history?site=` (scope `read`) lists level and confidence changes from the evidence chain, with personal entities resolved while the vault holds them.
  - `GET /api/v1/events/{id}` (scope `read`) shows how one event affected the level (`docs/events.md`).
- **People** (scope `operate`: analysts and admins, ADR 0062; a reason is required, both audited):
  - `POST /api/v1/sites/{site}/incident` declares an incident, which means level 5 until acknowledged;
  - `POST /api/v1/sites/{site}/level/acknowledge` allows the descent from 5.
- **Per source** (YAML `scoring:` or the API), a source can override:
  - `source_class`, `dimension` and `reliability`;
  - `critical`, which decides whether its silence raises the level.
- **Per inventory item,** `exposed: true` makes a known-exploited vulnerability on it a level-3 trigger instead of level 2.
- **On the site's public addresses,** a KEV-listed vulnerability that the exposure check finds (ADR 0058) is a level-3 trigger (`exposure.kev_on_public_address`, risk, held 7 days).
- **Correlation** (`docs/correlation.md`). Its signals come from a virtual source per site (class `correlation`). They weigh up to their cap but never count as a fact of their own for corroboration, and never for confidence.
- **Audit trail.** Every input the engine consumes is recorded in order (`engine_input`), together with what it changed, in one transaction. A restart resumes from the last snapshot plus the inputs after it.
- **Settings:** the `engine:` section of the configuration (`tick_s`, `rules_file`, …). A `rules_file` with an error stops the service with one line naming the field.

### Which count
`count` in the engine configuration (`engine.rules_file`) chooses how Evidence is counted: `reach`, the default, as described above, or `sources`, the count of [ADR 0022](adr/0022-alert-level-scoring-model.md) that seetact used up to 0.5, where the share of each source adds up.

At the first start after a change, the evidence in force is placed again from the recorded inputs. The level does not jump: it goes on from where it was, rises at once if the count asks for more, and otherwise comes down one level at a time with the usual waits. The change is in the audit log (`level.count_changed`). Every level change records the configuration version it was computed with, so a replay never mixes the two.

To see what the other count would have said, run `seetact replay --engine-config FILE` with a copy of the defaults and the other `count`.

### Time of events
Each input is applied at its own time, oldest first. A backlog the engine reads at its first start, or after a pause, keeps the time the events were received: a decoy hit from last night fires a trigger that ends 24 hours after the hit, and its signal has already decayed by the hours that passed. A source the engine meets for the first time is registered at its first event. Engine time never goes back: an event committed after later inputs were applied is applied at the current engine time, so the recorded past is never rewritten.

## Replay
`seetact replay --site S` re-runs a site's input log (`engine_input`). It only reads: nothing is written to the database or the evidence chain. It answers one of two questions, and never mixes them up.

- **Verify** (the default, with the installed configuration). It applies the recorded inputs in order to a fresh engine. Correlation results are already in the log as inputs of their own, so the rules are not run again. Each change it produces is compared with the stored change: time, from and to, reason, triggers and contributions. Scores may differ by at most 1 milli-point. Changes recorded before causes were kept first are compared with the 20 strongest replayed contributions, as they were kept then.
  - If they all match, it prints `ok` and exits with 0.
  - On the first divergence it prints `MISMATCH` and exits with 1. A mismatch means the input log or the evidence was altered, or the engine is not deterministic. Run `seetact verify` for the hash chains.
  - A log recorded with another engine configuration (`config_version`) is not compared. It is reported as such, and the remedy is a what-if.
- **What if** (`--engine-config FILE` and/or `--rules DIR`). It drops the recorded correlation results and runs the real inputs through the full pipeline, so correlation and level are computed together with the new configuration. The result is labelled *different computation*, with both configuration versions, and never as a mismatch. It exits with 0. Use it to tune the model in shadow mode before changing the installed configuration.

Both modes print a summary of the recorded and the replayed timeline over the window:
- the share of time at each level;
- the number of transitions;
- the rises to each level;
- the correlations fired per rule;
- the confidence changes.

`--from` and `--to` (ISO 8601, UTC) restrict the summary only. The computation always starts at the beginning of the log, because the state depends on everything before. `--json` prints the report as JSON. `--config` stays the settings file, as for every command.

`seetact replay --file F` replays an export file instead of the database (see [Export](export.md)).

A log whose earliest inputs have been removed by retention is a *partial* log. A fresh engine cannot reproduce it exactly, so `verify` reports it as not verifiable (exit 2), and a what-if labels its summary as partial.
