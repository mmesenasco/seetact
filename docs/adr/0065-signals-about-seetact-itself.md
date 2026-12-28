# ADR 0065 — Signals about seetact itself

- Status: Accepted
- Date: 2026-12-12
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amended: 2026-12-16, which actions are events and how lists show them (see "Amendment: attempts and changes, apart from the tools")
- Relates to: [ADR 0002](0002-product-scope-and-v0.1.md), [ADR 0011](0011-authentication.md), [ADR 0012](0012-evidence-integrity-and-personal-data.md), [ADR 0015](0015-token-scopes.md), [ADR 0025](0025-cyber-resilience-act-posture.md), [ADR 0043](0043-response-guides.md), [ADR 0045](0045-runtime-notification-channels.md), [ADR 0055](0055-event-explanations.md), [ADR 0062](0062-roles-and-site-access.md), [ADR 0063](0063-second-factor-and-single-sign-on.md)

## Context
seetact holds what an attacker wants: the level people trust, the evidence chains, personal data, and the keys its sources use to read other tools. Attempts against it stay in the audit chain today: failed sign-ins, a new admin, a removed second factor or a replaced credential are recorded but nobody is told. Nothing outside seetact notices when seetact goes quiet, and the threat model accepts that a chain rebuilt from scratch is caught only by a head copied elsewhere.

The more valuable and internal a component is, the further from it the signal of its compromise must be. seetact sees probing and the use of stolen credentials while it is intact; once someone controls its host, only something outside can still raise the alarm (`docs/hardening.md`).

## Decision
1. **Events about seetact itself.** The core turns what it already audits into events of a category of their own, `self`, with types `seetact.*`. They are created by the core only: no plugin may declare or send the category, and the ingest pipeline refuses it.

   | Type | From |
   |---|---|
   | `seetact.signin.failures` | failed or refused sign-ins, wrong second-factor codes, failed single sign-on: at least 5 in 15 minutes for one account or one address, then one event per burst, its count growing |
   | `seetact.signin.new_place` | a successful sign-in from a network (IPv4 /24, IPv6 /56) the person has not used in 90 days, when they have signed in from elsewhere in that time |
   | `seetact.admin.created` | a new admin, or a person made admin of all sites or of a site |
   | `seetact.token.admin_created` | an API token with the `admin` scope |
   | `seetact.break_glass.used` | an emergency account used |
   | `seetact.second_factor.removed` | a second factor turned off, by its owner or reset by an admin |
   | `seetact.access.changed` | sign-in with a password turned on or off, single sign-on changed or removed |
   | `seetact.credential.changed` | a source credential set or cleared; an AI connection added, removed or given a new key |
   | `seetact.vault.key_changed` | the vault key rotated or adopted |
   | `seetact.backup.restored` | a backup restored |
   | `seetact.notify.channel_changed` | a notification channel changed or removed |
   | `seetact.decoy.used` | a decoy token presented, or a sign-in tried with a decoy account (point 6a) |

2. **Read from the audit chain.** A loop in the server reads new audit entries after a cursor per chain and maps each action to its event. Actions taken from the command line, in another process, are seen the same way. On the first start the cursor begins at the current heads: history is not replayed. The counts of failed sign-ins live in memory: a restart starts them again.
3. **One internal source per site.** The events belong to a source the core creates for each site, `seetact.<site>` (a name no person can give a source). It has no token, cannot be changed, paused or retired, is not listed with the sources, has no freshness and never counts towards confidence.
4. **On which sites.** An event about an account goes to that account's sites. Everything else, and an account that does not exist, goes to every site.
5. **Never into the level.** The engine leaves the category out of the level and of correlation. A used decoy (point 6a) is the one exception: trigger `seetact.decoy_used`, at least level 4 for 24 hours on every site. seetact's own source enters the engine as a virtual deception source, so it never counts for confidence or corroboration.
6. **Always notified.** Each new event is notified at once, on every channel that serves one of its sites, whatever the channel's choice of changes: a channel that missed these would be the silence this decision is about. A channel gets one message per event, naming all its sites. Repeats inside a burst grow the event's count without a new message.
6a. **Decoys.** `seetact decoy token` makes an API token, listed with its owner's tokens and marked as a decoy, to leave where an intruder looks for keys; `seetact decoy account` an account with no password and no role. A decoy token gets the same 401 as a wrong one; a sign-in with a decoy account the same answer as a wrong password, and counts towards the sign-in limits. Each use is audited as `auth.decoy_used` (at most once a minute per decoy and address) and becomes a `seetact.decoy.used` event on every site, its count growing within 15 minutes. A revoked decoy token or an erased decoy account is silent. Decoys are created from the command line only, and a decoy account cannot be given a role. The marker is a plain column: whoever reads the database has no need for a token.
7. **Explained and guided.** Each type has its sentence under *What it means* (ADR 0055), and the category has a response guide (ADR 0043). The Overview lists the signals of the last 7 days not yet dismissed under *Needs attention*.
7a. **The sentinel** (`docs/sentinel.md`): `seetact sentinel serve`, the same image as a second service, ideally on another node, with its own YAML (`SEETACT_SENTINEL_CONFIG`), secrets, state file and channels that seetact cannot change; its code imports none of seetact's database layer, vault or evidence writer. seetact sends `teufelsberg.heartbeat/1` every minute and at once after an event about itself, signed with a shared secret, over HTTPS or plain HTTP to a private address or service name only; it carries chain heads, levels, the certificate fingerprint and a summary of self events, nothing personal. The sentinel refuses wrong signatures, timestamps beyond 5 minutes, replays and bodies over 64 KiB; it raises an alarm on silence (3 minutes, also right after it starts), a chain gone back, rewritten or missing, and another instance; it warns on a restart, version or certificate change outside a maintenance window, which is announced **only on the sentinel's node** (`seetact sentinel maintenance`), so that whoever controls seetact cannot hide behind one. An optional periodic report is **off by default**. A sentinel that stops confirming shows on seetact's Overview. In the sample stacks the service is commented out until a channel is configured.
7b. **The sentinel's channels**: a signed webhook, the user's own program (`exec`: fixed argument list, no shell, a clean environment, the alert on stdin and its short form in `SEETACT_SHORT`, a timeout, one run at a time, exit 0 = delivered) or files in a shared folder (`spool`: written atomically, files left over mean the channel is down); no per-service connectors. A short form of at most 180 ASCII bytes without addresses or names; per-channel grouping (`min_interval_s`, never for a critical alert); optional escalation from one channel to the next; a channel that fails three times in a row or leaves its folder full is reported on the others; optional periodic tests.
7c. **Anchoring, in the heartbeat.** The sentinel keeps a sample of the heads it saw (one an hour per chain, for a week) and, in its signed reply to a heartbeat, asks for the hash of one of those entries, at most every 10 minutes; seetact answers on its next heartbeat from its evidence tables. A different hash means the chain was rebuilt even though its head is consistent (`chain_history_rewritten`); an entry gone that retention did not remove (`chain_entry_missing`) and three heartbeats without an answer (`unanswered`) are alarms too. This replaces the endpoint with a `sentinel` scope first planned here: the questions travel on the push channel that exists, so the sentinel needs no route to seetact and holds no seetact token, one credential and one network permission fewer. An unsigned reply asks nothing; a forged question can only make seetact reveal an entry's hash, which is not secret.
7d. **The trap and the decoy source.** The sentinel can run a trap: a second listener (HTTPS with the user's certificate, or behind a proxy) that answers every request 401 without reading the body, at most `per_minute` requests looked at, and raises a critical `trap` alert per decoy every 15 minutes, with the caller's address in the full alert and never in the short form. `seetact decoy source` creates a paused source of a plugin read by address and key, whose address is the trap (under a path naming the decoy) and whose keys are random; seetact never starts it, and resuming it is refused and reported as `seetact.decoy.used`. Its only mark is an HMAC of its id with the sentinel's secret, kept as its plugin state. **Exceptions written here:** the trap is anonymous, against ADR 0011, because a decoy must accept whoever comes; it accepts no data beyond fixed fields and does nothing. It is not a network sensor (ADR 0025): it watches only for seetact's own keys.
7e. **The watcher.** With `watcher:` in its file the sentinel sends a beacon every `every_s` (300 s by default): one signed line of under 100 bytes (`SEETACT-BEACON 1 <start> <seq> <time> <open alarms> v1=<mac>`), with a secret the sentinel and the watcher share and seetact does not know, on the named channels, unchanged over webhook, program or spool, so a radio or an SMS can carry it; channels marked `only_beacons` never carry alerts. `seetact watcher serve` runs the same image in a third place from its own file, reaching neither seetact nor the sentinel: it takes beacons over HTTP or from a folder a bridge fills, raises an alarm after `silence_after_s` without one (900 s by default) and warns on a restart of the sentinel or three beacons lost, ignoring wrong, replayed or stale ones. Its channels are the sentinel's three kinds. **Times are set only in the two files, never from seetact's interface**: an administrator account taken over must not be able to lengthen them.
8. **Planned.** The split vault key and the instance seal get ADRs of their own.

## Consequences
- An attack on seetact is notified even when it does not move the level, and the notifications cannot be turned off per channel.
- Personal data follows the existing rules: the address is the event's actor, an attempted name is a pseudonym, an existing account a vault token; the evidence chain holds none of them in clear. The networks seen at sign-in are kept as keyed hashes for 90 days.
- A person who signs in from changing networks gets `new_place` events; they can be dismissed like any event.
- The trap is anonymous by design (ADR 0011) and a decoy, not a network sensor (ADR 0025): both are narrow exceptions (point 7d). Heartbeats and notifications are notifications, not write actions (ADR 0002).
- An attacker who controls seetact while it runs can stop these events. That is what the sentinel and the watcher are for.

## Amendment: attempts and changes, apart from the tools (2026-12-16)
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

The first test with a responder (ADR 0072) set up from the interface showed two things. Ordinary administration produced a stream of events, and those events were listed and counted with the attacks on the tools. Notifications made for an attack were spent on a person's own changes, and the live display counted failed sign-ins on seetact as attacks on the site.

1. **What is an event.** Two kinds of action stay events of the category `self`:
   - **attempts**, someone trying to get in: `seetact.signin.failures`, `seetact.signin.new_place`, `seetact.decoy.used`;
   - **changes that let seetact, or whoever holds a session, do more**:
     - administrators and admin tokens;
     - how people sign in, a second factor removed, an emergency account used;
     - the vault key, a restore;
     - notification channels changed or removed, since removing one is the simplest way to stop being told;
     - three types that replace `seetact.responder.changed`, `seetact.autonomy.changed` and `seetact.actions.switch_changed`:
       - `seetact.responder.armed`: a responder enabled while not in dry run, or its dry run turned off while enabled;
       - `seetact.autonomy.widened`: a mode that acts sooner, or, while it acts, a lower level, a shorter delay, a longer duration or a higher limit;
       - `seetact.actions.resumed`: the kill switch turned back on.

   Everything else stays in the audit chain only, as before this ADR:
   - credentials of sources and responders, AI connections;
   - a responder's other settings, created or deleted;
   - autonomy made narrower;
   - actions stopped.

   A replaced credential that blinds a source still shows as a source gone quiet, which lowers confidence. The audit details carry `widened` and `armed`, so the mapping reads them and works nothing out. Events already stored keep their types and their sentences.
2. **Never shown as an event of a tool.**
   - **Events list:** they are listed with their own look:
     - a neutral band and a cog;
     - the label *Attempt on seetact* or *Change to seetact*;
     - the sentence of point 7 instead of the type;
     - the line "Not an event of your tools";
     - for an administrator, a link to the audit, which says who did it.
   - **The filter "Events of":** the list and the API (`about=tools|seetact`) show your tools and seetact (the default), your tools only, or seetact itself only.
   - **Overview:** *Recent events* shows the tools only, because these events are under *Needs attention* (point 7).
   - **Live display (ADR 0041):** they are left out of the feed, the counters, the hours, the tactics and the targets. When some in the window are not dismissed, one line says how many, apart from the attacks.
3. **Notified as before.** Each event of point 1 is still notified on every channel (point 6), and `seetact.decoy.used` still raises the level (point 5).

