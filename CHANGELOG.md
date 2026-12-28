# Changelog

All notable changes, newest first. New entries are fragments under [`changes/`](changes/README.md), folded in under **Unreleased** with `python scripts/changelog.py`.

## 0.5.0 — 2026-12-21
The first release since 0.1.0. It carries everything since 0.2.0rc2, including the work
of 0.3 and 0.4, which were development stages on `main` and were never released:
- **AI that reads, never decides** (ADR 0047, 0060, 0071): triage of episodes, an
  investigation with checks run by code, a second opinion that must agree, and a case
  report drafted for a person to finish. A model sees tokens and counts, never a clear
  address, account or a person's words. The level and the confidence never depend on it.
- **Cases** (ADR 0071): episodes gathered into one situation, a draft at level 4 or 5,
  people's decisions and notes, and the NIS2 workflow with its reminders and drafts to
  fill in (ADR 0073); seetact never submits anything.
- **The first responder, CrowdSec** (ADR 0007, 0072): an approved proposal runs as a ban
  of an outside address, or of its network, for a limited time, and seetact undoes it when
  its time ends. A responder does nothing until a person enables it with a credential of
  its own; dry run records without writing; the kill switch stops every action at once.
- **Autonomy, experimental and off by default** (ADR 0048): a site can let seetact block an
  outside address on its own, inside limits a person set in advance, only when the level
  comes from the engine with a correlation behind it and a second model agrees.
- **Is it still there?**: seetact looks again after an action or a declared fix and says
  whether the problem is gone.

seetact says *observe-only* wherever no responder of the site can act, and otherwise that
it changes your systems only through actions a person approved or allowed in advance: on
the pages, in notifications, in `/api/v1/status` and in the `teufelsberg_info` metric.

**Upgrade.** The database migrates on start, as before (`database.auto_migrate`). Back up
first (`seetact backup create`). The image is now `ghcr.io/mmesenasco/seetact:0.5.0` (also `:0.5`);
the files in `deploy/` use that name. The same image is still published as
`ghcr.io/mmesenasco/teufelsberg` until 1.0 (ADR 0074), so a stack that pulls the old name
keeps updating. The published compose file defaults to 0.5.0. The `TEUFELSBERG_`
variable names keep working until 1.0, then stop (ADR 0042): use `SEETACT_`.

seetact is released under AGPL-3.0-only (ADR 0074); contributions are welcome under the
CLA described in `CONTRIBUTING.md`.

### Changed — the mode is computed everywhere
- Notifications, the weekly digest, the response guides, `GET /api/v1/status` (instance and per site) and the `teufelsberg_info` metric say *observe-only* while no responder can act, and otherwise that seetact changes systems only through actions a person approved or allowed in advance; notifications and `/api/v1/status` per site, the pages and guides as the line at the bottom of every page. A responder in dry run changes nothing.
- The threat model covers responders: their write credential, protected targets, autonomy under a flood, steered proposals, actions not undone and harmful approvals.

### Added
- **Responders carry out approved actions** (ADR 0072, point 5). They are a new plugin role, *actuators*, with their own write credential. Each is off until a person enables it, acts only on its own site, and only for the actions its plugin lists. An approval runs the action for the duration the person chooses, within the plugin's maximum. seetact undoes it when the time ends, or at once with *Undo now* on the case or `POST /api/v1/executions/{id}/undo`.
- **Checks and safeguards around every execution:**
  - the target is checked again just before the action runs;
  - the proposal's id is the idempotency key, so a restart never runs an action twice;
  - a failure shows as *failed*, never as done;
  - an undo that fails is tried again five times.
- **Kill switch:** `PUT /api/v1/actions/switch`, Settings → Response, or `seetact actions stop|resume|status`. It stops new executions; what is in place stays until its time ends or is undone. Held actions run again only while their proposal is valid.
- **Caps per site and per action per hour** (`response.max_per_site_hour`, `response.max_per_action_hour`), and a dry-run mode per responder.
- **Settings → Response** and `/api/v1/actuators` manage responders; `seetact actuator list|check|credential` does the same from the terminal. Responders can also be declared in the YAML under `response.actuators`.
- **Records:** every step is audited (`action.*`, `actuator.*`, `actions.switch_changed`), with the target as a vault token. New signals about seetact itself: `seetact.responder.changed` and `seetact.actions.switch_changed`; a responder credential counts as `seetact.credential.changed`.
- **The role `response`** now reads which actions an enabled responder of the site carries out.

### Added
- AI: a site can allow inference only in some places (ADR 0047, amended): *Settings → Site → Where AI may run*, `sites[].ai_allowed_locations` or `PUT /api/v1/sites/{site}/settings/ai_allowed_locations`. Each role, second opinion and investigation included, uses the first of its models that runs in an allowed place; with none, nothing is sent, the episode page gives the reason and *Needs attention* names the role that stopped. *Settings → AI* names the sites a connection does not serve.

### Added
- AI connection presets for three European providers with inference in Europe: Scaleway Generative APIs (Paris), OVHcloud AI Endpoints (Gravelines) and IONOS AI Model Hub (Berlin). All OpenAI-compatible with structured output; a key and a model of the provider's catalogue are needed, and *Test connection* lists the models the endpoint serves.

### Added — measuring the AI investigation
- `seetact ai eval NAME --role investigation` runs, on the shipped scenarios' labelled episodes, the triage and then an investigation from it, with the product's own rounds, limits and checks (ADR 0060). The checks read a temporary database built from the scenario, never the instance. It prints both readings side by side, the checks asked (and how many of those the label wanted), rounds, tokens and cost, then the triage's and the investigation's scores: correct, `unknown`, false alarms and missed. It says the most it can spend before it starts; the calls count in the connection's budget.
- Scenarios can give the investigation's checks something to read: `history` (older events, up to 90 days back), `assets`, an inventory product's `version`, `addresses`, `hostnames` and `exposed`, and `checks` on a labelled episode. Four episodes are labelled so far.

### Changed
- In the `exploit_unowned_product` scenario the firewall's VPN gateway is `vpn.example.com`, a host name the checks can look up, instead of `vpn`.

### Added
- AI triage input `teufelsberg.triage-input/6` (ADR 0070): each outside address carries `network` (AS number, organisation, research scanner, CDN), `unknown` where seetact could not tell; the episode says `actor_is_proxy` when the actor is a CDN's address, and `neighbours` counts the addresses of the same network that did the same at the same time, with a note. The prompt says an organisation is context, not a verdict. `seetact ai eval` scenarios can give an address's network (`network:`); `research_scanner` does.

### Changed
- The triage input is `teufelsberg.triage-input/4`. A CrowdSec event carries its scenario with what CrowdSec's catalogue says of it (label, description, ATT&CK tactics, CVEs); the episode always lists the CVEs it names, empty included, and the model is told never to name another; the facts models most often missed go as sentences (history, other addresses, the side of a listed address, an empty inventory, no CVE).
- The instructions ask for a summary that supports the chosen hypothesis.
- The episode page notes a valid answer whose summary calls a harmless episode targeted, or that names a CVE seetact did not give; `seetact ai eval` counts both.

### Added — the AI investigation engine (ADR 0060), not yet on the episode page
- After a successful triage an investigation reads the episode in rounds: the model asks for read-only checks, seetact runs them and sends the results back in aliases, and the model then writes a report. The report has a timeline, a hypothesis, evidence citing events or checks, unknowns, questions and next steps.
- Limits: 4 rounds, 12 checks and about 60,000 tokens per investigation, and 6 investigations per site and hour.
- Records: each investigation is an `ai_triage` record with role `investigation`, each check an `ai_check` record, and the audit trail gets an `ai.investigation` entry. `seetact ai audit` also reads the check results.
- Settings → AI has an *Investigation* role; with no model assigned it uses the triage's.
- Database migration 0045.

### Added — *Investigate* on the episode page (ADR 0060)
- Under the latest successful triage of an episode, an administrator can ask for an AI investigation. It runs in the background. Its checks appear as the model asks for them, each with its result as sent, then the report: summary, timeline, evidence linked to events and checks, what is still unknown, questions, next steps.
- Aliases are resolved for the person, including those a check introduced; accounts never are.
- API: `POST /api/v1/triages/{id}/investigation` (scope `admin`) and `GET /api/v1/episodes/{event id}/investigations` (scope `read`).
- A stop ends a running investigation as interrupted, without waiting for it.
- Database migration 0046.

### Changed
- AI connections on your network wait 300 seconds for an answer instead of 60, unless *Time limit for an answer* says otherwise: a model on a CPU can take minutes.
- A triage answer discarded because it cited something that is not in the episode now says which aliases it cited and which the episode has, on the episode page, in the API (`reason_detail`), in the audit entry and in the log. Anything else the model wrote there is only counted.
- `seetact ai eval` counts invalid answers by kind and lists the references cited most that were not in the input.

### Added
- AI connections: when a connection runs on its provider's global endpoint and the provider offers a regional one, *Settings → AI* says so with the surcharge, and points out a name that suggests another place (`mistral-eu` running globally). While such a connection serves a role and its provider offers inference in Europe, *Needs attention* tells the admins of every site once; *Keep it global* closes it (`POST /api/v1/ai/connections/{name}/keep-global`, audited). Connections made before the European endpoints were in the presets are not moved by the update.
- AI investigation: the same events can be investigated again when the connection, the model or the location changed (ADR 0060, amended): *Investigate again* says what changed and what the last investigation cost, and an episode's investigations are listed side by side.

### Added
- **Second key on proposed actions** (ADR 0072, point 6): when the `validator` role has a model, it reads the same input as the role `response`, without its answer, and proposes on its own. seetact compares action and target and shows, on each proposal, *second opinion agrees*, *proposed otherwise* or *no second opinion*; the key and the validator behind it are recorded with the proposal and in the audit. The validator's own proposals are never recorded as proposals.
- **A monthly token budget per AI role** (ADR 0071), on top of each connection's: Settings → AI → Roles, `PUT /api/v1/ai/roles/{role}/budget`, `GET /api/v1/ai/roles/budgets`, and in `seetact ai list`. A role that used its budget asks nobody until the next month and says why (`role_budget_exhausted`).
- **`seetact ai eval --role response`**: the proposals over the shipped scenarios, scored against the actions each episode calls for (`expect_actions`), with overreach, high-risk actions not called for and targets that are no alias of the episode. Every intrusion in the shipped scenarios is labelled; new scenarios `rotation_after_ban`, `signin_after_burst` and `noise_no_proposal`.

### Changed
- `seetact ai eval` now counts the neighbours of the actor's network in the input, as the product does (ADR 0070).

### Added
- The AI role `reporting` (ADR 0071): a first draft of the case report when the case is contained or closed, or with *Draft with AI* (`POST /api/v1/cases/{id}/report/draft`):
  - it reads the report's facts with aliases only, never the case's title, question, notes or a person's sections;
  - it fills only empty sections of a draft, marked *AI-generated, may be wrong* until a person edits them;
  - audited as `ai.reporting` and `case.report_drafted`; role and connection budgets apply.

### Added
- **Proposed actions** (ADR 0072): after an intrusion hypothesis, the AI role `response` proposes up to three actions for a case, from seetact's catalogue (block an address or its /24, challenge or block it at the CDN, sign an account out, disable it, quarantine a device, stop outbound traffic for a while, and internal ones: ask a person, look again later, check the exposure again, watch an address, draft an exception). Code resolves each target alias and checks the value (not inside the site's networks, not protected, not the site's own, not a CDN's; a network only with neighbours; a device only in the inventory and not critical or industrial); refused proposals stay visible with the reason. A person approves or rejects on the case page or with `POST /api/v1/proposals/{id}/decision`; the decision is recorded and audited, nothing runs ("no responder is connected"), and nobody approves acting on the address they connect from. Proposals expire after 24 hours. The role is in Settings → AI → Roles and uses the investigation's models, then the triage's, when it has none.

### Fixed
- An AI answer refused for citing something that is not in its input (often the name of an indicator list or a network) is no longer asked again unchanged.
  - The input now lists the references an answer may cite.
  - The second attempt adds a fixed message saying what was wrong, never the refused answer.
  - This applies to the triage, response, verify and investigation roles.

### Fixed
- The Investigate button on an episode looks like the other actions instead of a bare browser button; Remove and Show accounts buttons get the quiet style.
- Settings → AI: each role sits in its own block with a short description, so a role's name no longer runs into the previous role's save button.

### Added
- The role `verify` writes a short summary of each verification after an action or a declared fix, from counts only. It can only make the verdict more cautious: when it or the validator doubts a fix, the verification reads *cannot be confirmed* and the change is audited (`verification.doubted`).
- `seetact ai eval --role verify` scores the role on scenarios labelled with a look after an action, judged by the product's own code; two scenarios were added (`ban_then_quiet`, `ban_then_silence`) and `rotation_after_ban` is labelled.

### Added — similar catalogue names when the typed one is unknown
- The search of the names the vulnerability catalogues use (`GET /api/v1/inventory/names`) finds names by any part first, as before. When that finds fewer than asked, it adds the closest names by trigrams: "Forti Gate", "fortigate-60f", "Fortinet Inc." and "Disk Station" now find what the catalogues call them. Each result says `match: exact` or `approximate`. The index is kept in memory and rebuilt when the stored names change.
- The product form shows "No catalogue uses this exact name. Similar names:" with their entries per catalogue, when the typed name is unknown.
- `scripts/names_bench.py` measures, on a site's own catalogue names, how many of the 50 questions in `tests/data/catalogue_name_queries.yaml` find the expected name among the first five, by substring and by trigrams. It is the yardstick for any later model (local-model analysis, level 0).
- A short name the catalogue gives in brackets is matched as a word: "Cisco ASA" finds "adaptive security appliance (asa)" and "Citrix ADC" finds "application delivery controller (adc) and gateway" (when the vendor is typed too, or nothing else). A version or model number no longer hides the name: "Windows Server 2022" finds "windows". On KEV's names the bench goes from 39 of 47 questions to 45 of 49 (the questions now accept every name a catalogue uses for the same product).

### Added
- An **Audit** section in the main menu, for admins, starting with *Actions*: the audit log in words (who did what, on which site), with filters by site, kind, person and period, *only what is worth a look*, and for an admin of all sites a button that checks the hash chains. An admin of some sites sees those sites only. API: `GET /api/v1/audit/actions`. See `docs/audit.md`.

### Added
- Audit → *AI*, for analysts and admins: every triage, second opinion and investigation of their sites, with who asked for it or whether it ran by itself, what it concluded, a second opinion's verdict, the model, tokens and estimated cost, and the totals of what the filters select. Analysts reach the Audit section from the main menu, on this tab. API: `GET /api/v1/audit/ai`.

### Added
- Audit → *System log*, for admins: seetact's own warnings and errors (a source it cannot read, a model that fails, a slow database), with addresses replaced by `<ip>`, identical records counted on one line and floods counted, never dropped. Kept for `retention.system_log_days`, 30 days by default, editable in Settings → Retention and privacy. Nothing a source sends is kept. API: `GET /api/v1/audit/system`. ADR 0067.

### Added
- **Autonomy inside an envelope**, experimental and off by default (ADR 0048, ADR 0072 point 6). An admin of a site can let seetact act on its own, for low-risk actions a responder carries out, when nobody answers. Today that means a CrowdSec ban of an outside address.
  - The envelope sets: at once or after a delay; from level 4 or 5; for how long, at most the responder's default; at most so many an hour and so many targets a day; or observation only.
  - Code checks the keys: the engine's level, a correlation behind the episode, the second opinion agreeing, the limits and the kill switch. Otherwise the proposal waits for a person and the case says why.
  - A person's decision during the delay wins, and every key is checked again when it ends.
  - Every action is notified on all the site's channels (`action_waiting`, `action_taken`) with a link to the case and its undo, and recorded in the evidence (`autonomy.*`).
  - Settings → Response → Autonomy and `/api/v1/sites/{site}/autonomy` set it. A change is a signal about seetact itself (`seetact.autonomy.changed`).

### Added — sign-in with a password off, emergency accounts (ADR 0063)
- Sign-in with a password stays **on by default**. An admin of all sites can turn it off in Settings → Access, or set `auth.local_sign_in: false`, once single sign-on works and an emergency account can get in.
- When it is off, only emergency accounts sign in with a password, always with a second factor, and each use shows in Needs attention until reviewed. Other password sessions end at once.
- An emergency account is an admin of all sites, marked on the person's page or with `seetact user set --break-glass on`.
- The last emergency account cannot be taken away while sign-in with a password is off.
- `seetact access local-sign-in on` turns it back on from the host.
- Database migration 0052.

### Added
- **The case coordinator** (ADR 0071): when the level rises to 4 or 5, seetact puts the episodes behind the rise into the case that holds them or into a draft (the same draft for 24 hours), with or without AI. With AI set up, seetact's rules choose the next AI role for a case: a triage for each episode, a new one for events no triage has read (at most once an hour), and an investigation after a triage that sees an intrusion attempt while the level is 4 or more. One role at a time per case, two per site, at most 12 runs an hour per case; a sweep each minute picks up new events. The case page shows *Who is working*: role, outcome, model, where it ran, time, tokens, checks.
- The triage input (`teufelsberg.triage-input/7`) carries the case as facts: state, who opened it, hours open, other episodes as types, outcomes and times. Titles, questions and notes are never sent.
- *Declare an incident* opens the newest draft (became aware now) or a new case, and its answer names the case.

### Changed
- **A case that ends leaves nothing waiting** (ADR 0072, amendment of 2026-12-14). Closing or discarding a case:
  - withdraws its proposed actions nobody decided on (new state *withdrawn*, audited as `proposal.withdrawn`; a later decision is refused);
  - skips its AI tasks not yet run (`case_ended`). An investigation or a response queued for the case is never asked, and a response that finishes after the case ended proposes nothing.
  
  Decisions already taken stay as they are.

### Added
- The case report (ADR 0008, 0071):
  - facts assembled by seetact from the case (timeline with who did what, episodes, level changes, proposals and decisions, actions and undos, verifications, AI readings marked as such, notes);
  - four sections a person writes: what happened, impact, what was done, open points;
  - *Finalise* keeps the facts as they were;
  - exports as a page to print or save as PDF, and as Markdown;
  - API `GET`/`PUT /api/v1/cases/{id}/report`, `POST …/finalise` and `…/reopen`.

### Added
- **Cases** (ADR 0071): the incident register as cases, in the main menu. A case is a draft, open, contained, closed or discarded; opening one records when the organisation became aware. Open a case from an episode's page or add the episode to a case that is not closed; an episode is in at most one such case. Notes are added, never edited; *Take the case* sets its manager. Every change is audited, with a person's words only as vault tokens. A discarded draft goes with its events' retention; a closed case is kept as long as the evidence. API under `/api/v1/cases` (`read` to see, `operate` to change). Guide: `docs/cases.md`.

### Added
- Correlation `corr.origin_reached_around_cdn`: an address Cloudflare acted on also reached the site directly, and the site's firewall or IDS says it let it through, in any order within an hour. The origin answers visitors that skip the CDN: minimum level 3 for 24 h (trigger `network.origin_reached_around_cdn`), with its response guide (allow the web ports only from the CDN's ranges). Reverse proxies and CrowdSec never count, since behind the CDN they name the visitor's address for traffic that did pass through it.
- `corr.origin_maybe_reached_around_cdn`: the same when the firewall or IDS does not say whether it blocked (FortiGate, SonicWall, Sophos and WatchGuard report only what they drop): severity 55, no minimum level, its own guide.
- `attributes.blocked` in the field catalogue, set by the core from what the source said (`true`, `false`, absent when unknown; never "blocked" by default). `corr.access_after_probing` counts what Cloudflare stopped as probing. Engine scenario `origin_around_cdn`.

### Changed — seetact starts faster
- The shipped rules, guides and configuration are read with libyaml's parser when PyYAML has it (its wheels do), and the field catalogue is read once instead of once per rule. Starting the app takes about a third of the time it did; the test suite runs about a quarter faster.

### Added
- Cloudflare as a source (`cloudflare`): the security events of one zone (WAF, custom rules, rate limits, bot checks, DDoS, API Shield), read every 5 minutes from the GraphQL Analytics API with a read-only token (*Zone → Analytics → Read*), on every plan. The visitor's address is the actor, the requested host the target; a block or failed challenge is blocked, a challenge is never counted as blocked, `log` and a solved challenge are not blocked; exemptions (`allow`, `bypass`, `skip`) are not events. Cursor with overlap and de-duplication by Ray ID and rule, windows from the zone's own limits, a gap reported when data is older than Cloudflare keeps; errors in words (`cloudflare_forbidden`: "the token cannot read this zone's security events"), never with the token. *What it means* has one sentence per event type and the rule's description. Guide: `docs/integrations/cloudflare.md`.
- Source class `cdn` (ADR 0022 amendment): Evidence, reliability B, half-life 12 h, cap 15, so a CDN's own products alone keep the level at 2 or below. `blocked: false` now reads as "not blocked" (`outcome.py`).

### Added
- First-party modules (ADR 0073): the entry-point group `teufelsberg.modules` lets a separable package add routes, a panel on the case page and in Settings → Site, and a periodic task; the core never imports it.
- The regulatory workflow (module `compliance`), off by default per site: a person marks a case potentially significant, which starts the NIS2 Art. 23 deadlines (24 h, 72 h, one month); reminders go to the site's channels before each deadline and when it passes; three drafts (early warning, notification, final report) are prefilled from the case report, printable and exportable as Markdown, and never submitted by seetact. See `docs/compliance.md`.
- Notifications: a generic `case_reminder` type for a module's reminders on a case.

### Added
- **CrowdSec responder** (ADR 0072, point 5): with a machine registered for seetact on the Local API, an approved `block_address` or `block_network` becomes a CrowdSec ban of the address or the range, 4 hours unless the approver chooses otherwise, at most 24. seetact undoes it by deleting the decision.
  - The ban is an alert of scenario `seetact/<action>` carrying one decision with origin `cscli`.
  - An allowlisted address gets no decision and the action is recorded as failed (`not_applied`).
  - A retry reuses the alert of the same proposal.
  - Redirects are never followed with the machine's password or token.
  - Setup in `docs/integrations/crowdsec.md` ("Letting seetact ban") and on Settings → Response.

### Changed
- The CrowdSec collector drops alerts of the `seetact/` scenarios: seetact's own bans never come back as detections.

### Added — decoy tokens and accounts (ADR 0065)
- `seetact decoy token --name N --owner LOGIN` prints an API token to leave where an intruder looks for keys; `seetact decoy account --login L` creates an account with no password and no role; `seetact decoy list` shows them.
- A decoy token gets the same 401 as a wrong token, a sign-in with a decoy account the same answer as a wrong password. Each use (at most once a minute per decoy and address) becomes a `seetact.decoy.used` event on every site, notified at once, and the trigger `seetact.decoy_used` raises the level to at least 4 for 24 hours. seetact's own source enters the engine as a virtual source, so confidence is unaffected.
- Token lists (`seetact token list`, `GET /api/v1/tokens` with `decoy`) and the Users page mark decoys; a decoy account cannot be given a role.
- Migration 0056: `api_token.decoy`, `user.decoy`.

### Added — a bench for the product of a discovered device
- `scripts/names_bench.py --devices` measures how well seetact could propose a product for a device found by DHCP or ARP, from its network card's vendor and its host name (ADR 0064, point 7), on 53 devices in `tests/data/device_product_queries.yaml`: the vendor alone, the host name by trigrams, and trigrams then the local model. On KEV's names: 4, 14 and 20 right of 34, with 2, 0 and 1 wrong proposals. With `--database-url` and `--oui` it also lists the proposals for a site's own devices, without storing anything. Nothing in the product proposes yet.

### Added — a product proposed for a device without one
- The page of a device found by DHCP or ARP, or declared without a product, says what the device looks like when its host name and its network card's vendor point to a name the site's catalogues hold: "It looks like watchguard firebox (from the host name). Check it before adding it: seetact only compared names." *Add this product* opens the product form filled in with that name and the device's address; nothing is added until a person saves it. Phones, computers, household devices and default host names get no proposal. The API gives the same as `suggested_product` in `GET /api/v1/assets/{id}`. Names are compared by trigrams only (ADR 0064): the local model is not used for devices yet.
- The new product form can be opened filled in (`/settings/inventory/products/new?vendor=…&product=…&addresses=…`); only the site, name, product, addresses and host names are taken from the link.

### Fixed — on the live map, arcs start at their country's mark, and not blocked is a triangle
- One arc per country, from the country's own mark. Before, an arc started from the place with recent events while the mark sat at the country's busiest place, so the United States' arc ended away from its mark. The hover lists the country's busiest cities.
- Not blocked is an amber triangle around the mark, on the map, in the inset and in the legend. A hollow circle next to the filled dot of an unlisted address was hard to tell apart at wall distance.

### Changed — the live map's arcs mean "happening now", and its points say more on hover
- Arcs are drawn only from places with an event in the last hour, and from places an attack got through from at any time of the day; those that got through come first, then listed places, then the busiest. Before, six listed places of the day could take every arc, and a place attacking minutes earlier and on no list had none.
- Hovering over a country's mark or the start of an arc, on the map or in the inset, shows its place, events and addresses in 24 hours, how many were blocked, whether one got through, the indicator lists that name it, its commonest kinds of event and the time of the last one. No addresses: the feed shows them.
- The inset keeps clear of marks and their labels, not only of their centres: the United States' mark no longer sits on its edge.
- The footer shows the DB-IP and Natural Earth credits first and a short observe-only note; the full sentence shows on hover. At 1920 pixels the DB-IP credit, which its licence requires, was cut off.

### Fixed — the live map's signs say what they mean
- The thin arc of an attack from a listed address could be read as the line to a command server: both were solid red lines in the legend. The legend now shows the command-server line as it is drawn, thick and dashed, and a listed attacker's arc is thin.
- A country marked as listed always shows the arc of its listed place: listed places are drawn first among the six arcs. Before, the United States could carry the "listed" diamond with a "not listed" arc.
- The inset keeps the map's grey shades of the countries (they came out black), and its labels stay inside it, using the country's code when the name does not fit ("Polan" before).
- Every row of the live feed says how old it is, also within the first hour.

### Added
- Live display: the most active organisations under the most targeted assets (bars, addresses and research scanners on hover; a note while there is no organisation database), a *research scanner (Censys)* label on feed rows whose every event comes from one, and one feed row, "×N addresses", for neighbouring addresses of one network (same AS, else same /24 or /48) on the same target with the same outcome. The display reads only reverse-DNS answers already known; feed items carry `organisation`, `network`, `network_label` and `scanner` (ADR 0070).

### Changed — threat model and hardening guide
- The threat model lists the outbound credentials seetact holds (feeds, Microsoft 365, the CrowdSec bouncer key, client certificates, AI keys), what someone with both the database and the vault key can decrypt, and that attacks on seetact itself are audited but not yet notified.
- New page `docs/hardening.md`, "Protecting seetact itself": what to do today (vault key apart from the data, sign-in, management port, least privilege, watching seetact and its host from outside) and the protections that are planned.
- The UI structure reserves a Settings page, *Protecting seetact*, that will show which protections are in place.

### Fixed — public addresses read at once; a rate limit ends an earlier error
- Setting or changing the site's public addresses wakes the exposure check, which reads them at once. Before, after a first "the site has no public addresses", it waited for its next daily read.
- A provider that answers with a rate limit (HTTP 429) after an earlier failure takes the source out of *Error*, as long as a good read exists: its last list stays in use. With nothing read yet, the error stands. *Needs attention* now also says when seetact reads again.

### Added
- The seetact mark is the browser tab's icon on every page, including sign-in, the live display and reports: the outline only, in the same light grey as the menu's mark, with no coloured sector.

### Added
- MISP, TAXII and indicator-list sources take the certificate of a server's own certificate authority (`ca_certificate`, *Certificate authority*): an instance with an internal or self-signed certificate can be read without a public certificate in front of it. It is trusted besides the public authorities, never instead of them; the check cannot be turned off. *Try the address* uses it too.

### Changed
- A server whose certificate is not signed by a trusted authority is reported as `tls_untrusted`, in words, instead of "could not be reached".

### Added
- The organisation that announces an outside address (its autonomous system) on the event and episode pages, from DB-IP IP to ASN Lite (CC BY 4.0, ADR 0070): downloaded once a month beside the geolocation, or a file of your own (`geoip.asn_file`); `geoip.organisation: false` turns it off. Looked up when a page shows it, never stored, never looked up for private addresses or the site's own; it does not change the level or the confidence. `seetact geoip status|update` covers both databases.

### Changed
- AI investigation: each check says which entities it fits, and a check asked for one it does not fit (the device behind an external scanner, the events aimed at it) is refused before it runs, with the checks that fit; `seetact ai eval --role investigation` counts these refusals. The exposure check of the site is `site_exposure`, without an alias, and the triage input (`teufelsberg.triage-input/5`) calls it `site_exposure` with the words "the organisation's own public services, not an actor's". The site's own public addresses and domains are marked as such, so one of the site's domains is no longer an unknown device. Lists of addresses in check results name the ten most active and count the rest, instead of giving every address an alias.

### Added — the checks of an AI investigation (ADR 0060), not yet reachable
- `teufelsberg.ai.checks`: the closed catalogue of read-only checks an AI investigation will ask for. The checks are actor and target history, account activity, asset, exposure, intel, correlations, related actors and vulnerability. Each reads one site, never past event retention, within row and size limits, and answers only in aliases. A request outside the catalogue gives an error result. Nothing calls these checks yet: the round protocol, the records and the episode page come next.

### Changed
- AI investigation: a valid report is checked by code and kept, with a *Note* on the episode page and a count in `seetact ai eval --role investigation`: a timeline line that cites no event and gives no range, CVEs mentioned when the episode names none, plus the triage's checks (summary against hypothesis, CVEs not in the input). The model is told to anchor the timeline, keep check results in the evidence, never ask what it was given and not mention CVEs the input lacks. After a triage that found nothing to do, the page says so above *Investigate* with what an investigation has cost on the site. The investigation shows where inference ran, check lines count days and hours in words, and the refused checks of the previous change have their label.

### Fixed
- Indicator feeds: an address that now returns a web page (a list moved behind a sign-in, as ELLIO's community feed on 13 December 2026) is refused as `web_page`, naming the host a redirect led to; an answer whose entries are more than 90 % unreadable is refused at any read (`mostly_unreadable`), keeping the last good list; and a first read with no address at all puts the source in error (`no_addresses`) instead of showing it as healthy with an empty list. *Try the address* says the same before the source is created.

### Added
- A local helper model suggests the names vulnerability catalogues use when you declare a product (ADR 0064). Off by default: **Settings → AI → Local model → Turn on** downloads `BAAI/bge-small-en-v1.5` (MIT, about 133 MB) once from Hugging Face, checks its SHA-256 and loads it. It runs on this machine, sends nothing out, and only ranks names the catalogues already hold; its suggestions follow the exact and approximate ones, marked "suggested by the local model". `seetact model status` and `seetact model install --from DIR` (offline copy) on the command line; `GET`/`PUT /api/v1/settings/local-model`.
- On KEV's names, the expected name is among the first five suggestions for 47 of 49 questions with the model, 45 without.

### Changed
- The image installs the runtime of the model (`onnxruntime`, the new `ml` extra), not the model itself.

### Added — requested names that look like your domains
- A host name a client sent (CrowdSec's `target_fqdn`) that is not one of the site's domains but looks like one is marked on the event: the domain it imitates (`lookalike_of`) and how (`lookalike_kind`: look-alike characters, one letter changed, another ending, or your name inside a longer one). The event page says "The requested name looks like your domain … Names like this are often used for phishing, or to test what your server answers."; the AI triage receives the kind, never the name. Such an event is a finding of its own, not merged with other invented names from the same address. The level does not change. Nothing is compared until the site's domains are set.

### Added
- Neighbouring addresses (ADR 0070): on the Events page, episodes of outside addresses of one organisation (or one /24) that overlap within 10 minutes and share a target or a type show as one row, with their episodes inside and any not-blocked one said. The investigation check `related_actors` also counts the addresses of the same network (the organisation's name, never a prefix). Worked out when read; the level and the confidence do not change.

### Added
- Nextcloud source (`nextcloud`, syslog): failed and successful sign-ins, a second factor refused, new accounts, changed passwords, accounts added to the administrators, shares outside the organisation (public link, e-mail, another server), apps enabled and the brute-force protection's notices, from Nextcloud's audit log. File operations are counted and dropped; the core's duplicate "Login failed" line is dropped so a failure counts once. Event types follow Microsoft 365's, so the sign-in and account rules apply as they are. Built from Nextcloud's source (versions 31 to 36). Guide: `docs/integrations/nextcloud.md`.

### Changed — one development image, built each night (ADR 0059)
- CI publishes `:nightly` (amd64 and arm64) once a night from `main`, after the checks and every test. A manual run on `main` publishes it at once.
- The Swarm stack's default image is `:nightly` (`TB_IMAGE_TAG`). With Portainer following `main` and re-pulling on polling, a test deployment updates itself each morning.

### Added
- OpenCloud source (`opencloud`, syslog): failed and successful sign-ins, new accounts, changed or reset passwords, the Admin or Space Admin role given, public links and shares to other servers, and refused admin actions, from OpenCloud's audit stream (9.3 and later, `OC_AUDIT_ENABLED`). File operations are counted and dropped; the legacy audit log is not read. Event types follow Microsoft 365's, so the sign-in and account rules apply as they are. Built from OpenCloud's documentation and source. Guide: `docs/integrations/opencloud.md`.

### Added — your profile (ADR 0062)
Everyone signed in has a profile at `/profile`, linked at the top right, and `/api/v1/me`. There you can:
- see your roles;
- change your password: your other sessions end, and five wrong current passwords sign you out;
- sign out everywhere else;
- make and revoke your own API tokens, with at most what you hold, on your sites.

### Changed
- `/api/v1/tokens` is no longer for administrators only. Everyone with `read` lists, creates and revokes their own tokens.
- `?all=1` lists every person's tokens, with the owner, for an admin of all sites, who may also revoke any token.

### Added
- CDN and proxy addresses (ADR 0070): seetact reads Cloudflare's published ranges once a day (last good copy kept; `network_context.proxy_ranges: false` turns it off). An event whose actor is a Cloudflare address says so on its page with what to set at the origin (`CF-Connecting-IP`), is not matched against indicator lists, is not counted as an attacker on the live display, and *Needs attention* names the source until 7 days pass without such events. The level and the confidence do not change. CrowdSec's guide gains "Behind a CDN" with the Nginx Proxy Manager setting.

### Changed — publication (ADR 0074)
- seetact is published under the AGPL-3.0-only: `LICENSE`, the licence in the package metadata and SPDX lines at the top of every Python source file. A commercial licence remains available from the copyright holder (ADR 0024).
- The image is published as `ghcr.io/mmesenasco/seetact` as well as `ghcr.io/mmesenasco/teufelsberg`, with the same tags; the old name keeps working until 1.0.
- The README describes the product as it is today, with its integrations; the Compose and Swarm guides no longer need a registry login for the public image.

### Added — contributing
- `CONTRIBUTING.md`, `CLA.md` (individual CLA, signed once through the check on a first pull request), `SECURITY.md` (private reports through GitHub) and `CODE_OF_CONDUCT.md`; issue forms for bugs and feature requests.

### Added
- Research scanners on the event and episode pages (ADR 0070): an outside address whose reverse DNS name ends with a listed suffix (Censys, Shodan) and resolves back to the same address is labelled "Research scanner: Censys, reverse DNS confirmed", and *What it means* says the scan is not aimed at you. It still counts as a hostile event; nothing is stored. Lookups are bounded and cached; `network_context.reverse_dns: false` turns them off.

### Fixed
- Settings → Response: a responder's number options show their unit and description ("10 seconds", what it is for), and the CrowdSec timeout is labelled "Wait for the Local API at most"; after saving the kill switch, a responder or an autonomy entry, the page returns to that part with its notice there, not at the top.

### Changed
- Settings → Response, after the first test with a real CrowdSec responder:
  - the page is in the menu;
  - each responder shows its state and its mode (dry run or for real) apart, its settings (its address, for one) and its action lengths, with its actions on one line;
  - *Change settings* changes the options in place, so there is no need to delete and recreate a responder;
  - the credential field is named by its title ("Machine password") and says to type the value itself;
  - *Delete* asks for confirmation next to the responder;
  - the result of *Check* shows on the responder;
  - a new responder starts in dry run, and options with a default are under *Advanced options*;
  - a name already taken is said next to the form.
- The line at the bottom of every page no longer says *Observe-only* while a responder can act for real.

### Fixed
- A failed *Check* says why: name not found (a service name from inside a container), nothing listening on the port, a TLS failure or no route. The log gets the same reason as a code, without the address.

### Added — roles: viewer, analyst, admin, and identity as a grant (ADR 0062)
- People have a role on all sites:
  - a **viewer** reads;
  - an **analyst** also dismisses and expects events, manages exceptions, acknowledges the level or declares an incident, asks for triages and investigations, and sets a device's criticality;
  - an **admin** does everything.
- Seeing personal data in clear (`identity`) is granted per person.
- A new scope `operate` covers an analyst's work. The endpoints that need it moved from `admin`, so `admin` tokens still work.
- API tokens never hold more than their owner can do now, and nobody can create a token above their own access.
- Command line: `seetact user create --login X --role R [--identity]` and `seetact user set`.
- Existing people stay admins with identity, and existing admin tokens keep identity.
- Database migration 0048.

### Fixed — the test that every route declares a scope checked nothing
With FastAPI 0.16x the test found no routes inside included routers, so it passed on an empty list. It now walks the whole API.

### Added — second factor (ADR 0063)
- Sign-in can ask for a code from an authenticator app (TOTP):
  - a person sets it up from their profile, with a QR image or the key as text;
  - they get ten single-use recovery codes;
  - they can renew the codes or turn the second factor off with a code.
- `auth.second_factor_required: nobody | admins | everyone` makes it required. A person without one sets it up right after the password.
- An admin of all sites can turn another person's second factor off for a lost phone.
- Wrong codes count towards the sign-in limits. A code works once.
- The secret is sealed under the vault key and follows `seetact vault rotate-key`.
- New dependency: `segno` (BSD-3-Clause) for the QR image.
- Database migration 0050.

### Added — security keys as a second factor (ADR 0066)
- A person can add security keys (FIDO2/WebAuthn) from their profile and touch one at sign-in after the password; the app code and recovery codes still work. Keys are bound to `server.public_url`; no attestation is kept; a counter that goes back is refused.
- `auth.security_key_required` (`nobody`, `admins`, `everyone`): for those people an app code is not enough; they add a key right after the password if they have none, and a recovery code still opens the account when the key is lost.
- API: `GET|POST /api/v1/me/security-keys`, `POST /api/v1/me/security-keys/options`, `DELETE /api/v1/me/security-keys/{id}` (a signed-in session only). An admin's reset of the second factor removes the keys too; removing one is reported as `seetact.second_factor.removed`.
- New dependency `webauthn` (BSD-3-Clause); `cryptography` 49 or later. Migration 0057.

### Added — "Seen before" on the event's page
- The event's page now shows what came before the event, the same history the AI triage reads:
  - the address's earlier events in the last 30 days;
  - other addresses with the same type of event in the 24 hours before;
  - earlier events of the type dismissed, by reason, and those expected by an exception;
  - when the type was last seen;
  - how long the source has been sending events, when that is under 30 days, so "first time seen" is not read as more than it is.

  The panel shows counts and dates only (`GET /api/v1/events/{id}/precedents`, `read` scope) and is loaded after the page.
- The list of events filters by type (`type=`, in the API and under *More filters*); "Show these events" in the panel opens it.
- The triage's history now comes from `precedents.py`: same queries, same input.

### Added — events about seetact itself (ADR 0065)
- Bursts of failed sign-ins (5 in 15 minutes for an account or an address), sign-ins from a network not used in 90 days, new admins and admin tokens, emergency accounts used, removed second factors, changed sign-in methods, credentials, AI connection keys, notification channels and vault keys, and restored backups become events of the category `self` (`seetact.*`), read from the audit chain, so command-line actions are included.
- They belong to an internal source per site, `seetact.<site>`, which is not listed or managed and never counts towards confidence. An event about an account goes to its sites, everything else to every site.
- They never change the level and are not correlated. Each new one is notified at once on every channel serving its sites, whatever the channel's choice of changes (`"type": "self_signal"`; CEF severity 7). The Overview lists the last 7 days' under *Needs attention* until dismissed.
- Each type has its sentence under *What it means*, and the category a response guide.
- New tables `self_signal_cursor` and `sign_in_place` (migration 0055); networks are keyed hashes, kept 90 days and forgotten when a person is erased or the vault key changes.

### Changed
- Events about seetact itself are only attempts to get in and changes that let seetact, or whoever holds a session, do more. Ordinary administration (credentials, AI connections, a responder's settings, narrower autonomy, actions stopped) stays in the audit. New types `seetact.responder.armed`, `seetact.autonomy.widened` and `seetact.actions.resumed` replace `seetact.responder.changed`, `seetact.autonomy.changed` and `seetact.actions.switch_changed`.
- These events no longer look like events of your tools:
  - in the events list they carry a cog and the label *Change to seetact* or *Attempt on seetact*, with their sentence and a link to the audit;
  - the filter *Events of* (API `about=tools|seetact`) shows your tools, seetact, or both;
  - the Overview's *Recent events* lists your tools only.

### Fixed
- The live display no longer counts failed sign-ins on seetact as attacks on the site. Events about seetact are left out of its feed, counters, hours, tactics and targets, and one line says how many are not dismissed.

### Added — anchoring of the evidence chains by the sentinel (ADR 0065)
- The sentinel samples the heads it sees (one an hour per chain, for a week) and, at most every 10 minutes, asks in its signed reply to a heartbeat for the hash of a sampled entry; seetact answers on its next heartbeat. Another hash raises `chain_history_rewritten` (a chain rebuilt with a consistent head), a missing entry not removed by retention `chain_entry_missing`, three heartbeats without an answer `unanswered`.
- The questions travel on the heartbeat: no endpoint, scope or token for the sentinel on seetact's side. A successful heartbeat is now answered with 200 and the signed reply `teufelsberg.sentinel-reply/1`.

### Added — the sentinel's channels (ADR 0065)
- Besides the signed webhook, a sentinel channel can be a program of yours (`kind: exec`: fixed arguments, no shell, a clean environment, the alert as JSON on stdin and its short form in `SEETACT_SHORT`, exit 0 = delivered) or a spool folder (`kind: spool`: one JSON file per alert, written atomically, for a container of yours to send and delete).
- Every alert carries a short form of at most 180 ASCII bytes without addresses or names, for SMS, radio or a pager.
- `min_interval_s` groups alerts on narrow channels (a summary follows; a critical alert is never held); `escalation.after_s` sends to the next channel only when the previous one has not delivered; a channel that fails three times in a row, or whose folder nobody empties, is reported on the others; `test_every_h` sends periodic tests; `seetact sentinel test [CHANNEL]`.

### Added — the sentinel's trap and decoy sources (ADR 0065)
- With `trap:` in its configuration, the sentinel runs a second listener that answers every request 401 without reading the body and raises a critical `trap` alert per decoy every 15 minutes (the caller's address in the full alert, never in the short form); `per_minute` caps what it looks at.
- `seetact decoy source --name N --plugin P --site S --trap-url U` creates a paused source of a tool read by address and key, pointing at the trap with random keys: keys decrypted from a stolen database lead there. seetact never starts it; resuming it is refused and reported as `seetact.decoy.used`. Its only mark derives from the sentinel's secret. `seetact decoy list` shows it.

### Added
- The sentinel keeps share B of a split vault key (`seetact sentinel share import`, sealed with its own secret) and gives it to each start of seetact, sealed for a key that start made for itself (ADR 0069). seetact asks at `POST /share`, stays not ready until it has the share and then opens its vault. The sentinel reports every delivery, waits for the old start to stop before giving it to a restart, refuses a second seetact beside a running one, and keeps the share back after a used decoy, a trap hit, a rebuilt chain, an unanswered question or another instance, until a person runs `seetact sentinel release` on its node.

### Added — the watcher (ADR 0065)
- `seetact watcher serve` runs the same image in a third place, from its own file (`SEETACT_WATCHER_CONFIG`, example in `config.watcher.example.yaml`): it expects the sentinel's beacon and raises an alarm on its own channels (webhook, program, spool) when it stops for `silence_after_s` (900 s by default); it warns on a restart of the sentinel and on three or more beacons lost. Beacons arrive on `POST /beacon` or as files a bridge drops in `inbox`. `seetact watcher status | test [CHANNEL]`.
- With `watcher:` in its file, the sentinel sends the beacon every `every_s` (300 s by default): one signed line under 100 bytes, with a secret seetact does not know, unchanged over every channel kind so a radio or an SMS can carry it. Channels marked `only_beacons` never carry alerts.
- Times are set only in the files, never from seetact's interface.

### Added — the sentinel (ADR 0065)
- `seetact sentinel serve` runs a second service from the same image, with its own configuration (`SEETACT_SENTINEL_CONFIG`, example in `config.sentinel.example.yaml`), secrets, state and channels that seetact cannot change. Guide: `docs/sentinel.md`.
- seetact sends it a signed heartbeat (`teufelsberg.heartbeat/1`) every minute, and at once after an event about itself, when `SEETACT_SENTINEL__URL` and `SEETACT_SENTINEL__SECRET_FILE` are set: chain heads, levels and confidence, the certificate fingerprint and a summary of self events; nothing personal. Plain HTTP only to a private address or a service name.
- The sentinel raises alarms on a signed webhook (`teufelsberg.sentinel/1`) when the heartbeat stops, a chain goes back, is rewritten or disappears, another instance speaks, or seetact reports an action on itself (a used decoy is critical); it warns on restarts, new versions and certificates outside a maintenance window announced on its node. Deliveries are retried for 24 hours. An optional periodic report is off by default.
- On its node: `seetact sentinel status | maintenance 30m | clear [KEY] | test`.
- seetact's Overview shows when the sentinel stops confirming. The service is commented out in the Swarm and Compose samples; the image prepares `/var/lib/seetact-sentinel`, and the container health check finds the sentinel's port.

### Added — an admin of one site (ADR 0062)
An admin of one site manages that site:
- its sources: create, change, credentials, tokens, CSAF keys, retire;
- its devices and products;
- its displays;
- the notification channels that serve only sites they administer;
- the site's name, address, contacts, domains and public addresses.

Lists and site menus in those pages hold only the sites they administer. Another site's records answer 404; one of a site they only read answers 403.

Instance-wide settings stay with admins of all sites:
- people and API tokens;
- AI;
- retention;
- the vault key, backups and TLS;
- the digest schedule;
- channels for every site;
- reports with addresses.

The AI and Retention menu entries show only to them.

### Added
- Your organisation on reports: *Settings → Site → Organisation on reports* takes a name and a logo (PNG or JPEG, at most 200 KB and 1,024 pixels a side; no SVG), shown at the top of the case report and the period report when *Show on reports* is on, with a small "Prepared with seetact" line. API `GET`/`PUT /api/v1/sites/{site}/branding` and `GET …/branding/logo`; audited without the file.

### Added — roles per site (ADR 0062)
- A person can have a role on named sites, besides or instead of a role on all sites. On each site the higher of the two counts.
- Everything a person sees is limited to their sites:
  - lists, counts, searches and site menus;
  - the overview, history, events, episodes, inventory, sources, exceptions, rules, reports and the live display.
- Another site, or a record of another site, answers 404, as if it did not exist.
- API tokens follow their owner's sites.
- Instance-wide figures are for readers of all sites: evidence chains in the status, `/metrics`.
- An admin of one site works there like an analyst until the one-site admin comes. Settings stay with admins of all sites.
- Command line: `seetact user create --site S` and `seetact user set --login X --role R|none [--site S]`.
- Database migration 0049.

### Changed
- `/events?site=` with a site that is not one of the person's now answers 404 instead of an empty page.

### Added — a connected firewall or hypervisor enters the inventory with its product (ADR 0061)
- A FortiGate, OPNsense, Sophos, WatchGuard, SonicWall, ESXi or Veeam source puts its product on each sender that is a single address. The product shows "reported by" the source, so KEV, EUVD and CSAF are matched to the device without declaring it. It follows the source's senders and goes when the source is retired.
- A person always wins:
  - a product already declared stays, and the source adds nothing;
  - declaring the product replaces the source's;
  - changing it makes it yours.
- The version is not read from logs yet.
- Database migration 0047.

### Fixed
- Sources seetact reads: when the last read failed while the source still counts as working, the source's page and the list of sources say so beside the status, with how old the data in use is. An error older than the last good read shows as an earlier error, cleared by that read, instead of the current one. After *Fetch now* the page reloads until the read ends and gives its outcome instead of "Read requested". These pages show the last good read where they showed the last event.

### Added — single sign-on with OpenID Connect (ADR 0063)
- People can sign in with the organisation's accounts: Entra ID, Google Workspace, Keycloak, Authentik and others.
- An admin of all sites sets the provider in **Settings → Access** (`/api/v1/settings/access`), or under `auth.oidc` in the configuration file.
- People link their own account from their profile. Optionally, the provider adds people whose groups give a role, and their roles follow those groups at every sign-in.
- The ID token is verified in seetact (PKCE, state, nonce; RS256, PS256 or ES256 only).
- The client secret is sealed under the vault key and follows `seetact vault rotate-key`.
- Database migration 0051.

### Added — API tokens limited to some sites
- An API token can be limited to some of its owner's sites (ADR 0062, point 6): *Only these sites* on the profile page, `sites` in `POST /api/v1/tokens`, or `seetact token create --site S`. On those sites it holds what its owner holds there; it reaches no other site and, even for an admin of all sites, no instance setting, user or token of others. A site the owner loses leaves the token too. Tokens without a limit, including every existing one, keep following all of their owner's sites. The token list and `token list` show the sites; `token.created` audit entries record them.

### Changed — the AI triage gets the facts it used to ask for
- When the site has an exposure check, the triage input says what it last saw on the public addresses: open services as `port/transport`, how many known vulnerabilities and how many of them KEV lists, and how old the read is. No address and no product text are sent. The model then uses these facts instead of asking which services are exposed.
- A request to the proxy's own default host, or with a host name that is not the site's, goes as `target_kind` instead of a missing target. The requester's name never leaves.
- The checks name seetact's pages as you see them (*Settings > Inventory*, a source's page, *Settings > Site*), never a kind of tool. With no product declared, declaring the products in the inventory can be the check.
- The input leaves out `simulated: false`, and a peer that is the actor itself. Its schema is now `teufelsberg.triage-input/3`.
- On the episode page, a confirmed inference location reads as one sentence: "Inference: Global, confirmed by the provider".

### Changed — clearer pages
- The kill switch button is red and its state is shown with a mark; it no longer looks like a main action.
- Counts read "1 event", "1 day", "1 request" instead of a plural.
- History says when a trigger holds the level above what the scores alone would give, and the score line reads in plain words.
- The top bar says where you are on an event, an episode or a case; on a phone it keeps the badge, Profile and Sign out on one line, and the level card keeps its (i) next to the title.
- Field and secondary button borders reach 3:1 against their background.
- Links: underlined inside sentences; row titles, "Back to…" and pager links are not.
- The two links under the level stand on their own lines.
- Event types wrap only after a dot or an underscore.
- Sources: "liveness unknown" is explained once under the list.

### Added — Settings → Users (ADR 0062)
- An admin of all sites can manage people at `/settings/users`:
  - add a person with a password they choose and roles on every site or per site;
  - grant identity;
  - set a new password, which signs the person out everywhere;
  - disable a person: their sessions end and their API tokens stop working;
  - erase a person.
- The same operations are in the API at `/api/v1/users`.
- Nobody disables or erases themselves, and the last active admin of all sites stays one.
- `user.changed` audit entries now also record whether the person is disabled.

### Added
- `seetact vault split --out DIR` splits the vault key in three shares, any two of which open it (ADR 0069): share A replaces the key in seetact's secret store (`SEETACT_SECRETS__VAULT_SHARE_FILE`), B is for the sentinel, C is kept offline for recovery. seetact rebuilds the key in memory at each start; with share A alone it stays not ready. A start with a second share mounted as `SEETACT_SECRETS__VAULT_RECOVERY_SHARE_FILE` is reported at once as `seetact.vault.recovery_used`. `vault rotate-key --shares-dir DIR` rotates a split key into new shares. The sentinel's delivery of share B follows in a later change.

### Security
- The vault's values (the addresses, usernames, accounts and notes the evidence refers to) are sealed at rest under a key derived from the vault key (ADR 0068), so a database copy, dump or backup without the key no longer reveals them. Existing values are sealed at the next start. `vault rotate-key` seals them again with the new key; `vault adopt-key`, after losing the key, erases the values it cannot open (their tokens and the evidence stay).

### Added
- **Is it still there?** (ADR 0071, point 5). seetact looks again an hour after an action ran, after the window of a fix a person declares on the case (`POST /api/v1/cases/{id}/fix`, the "Declare the fix" form), and four hours after an approved *look again later*.
  - The code reads the window: the target and its neighbours, the rules that fire again, and whether every source was alive.
  - The verdict is *still there*, *no longer seen* (only with live sources), or *cannot be confirmed*.
  - *Still there* asks for proposals once more, with counts only. *No longer seen* never closes the case on its own.
  - The case page has a new "Is it still there?" section.

### Added
- A client certificate (mutual TLS) for the TAXII, MISP and indicator feed sources, for servers that ask for one such as CISA AIS: the certificate with its chain, its key and the key's password are pasted on the source's page and stored encrypted. The key is checked against the certificate before each read; the page shows the certificate's subject, issuer and expiry, and *Needs attention* warns 30 days before it expires. A server that refuses the connection for want of a certificate is reported as `tls_client_refused`, apart from an untrusted server.

### Fixed
- A TLS alert a feed server sends after the handshake is reported in words instead of stopping the read with an unhandled error.

## 0.2.0rc2 — 2026-12-09
Second release candidate of v0.2, still observe-only (ADR 0002). It fixes what testing
of rc1 found and adds:
- what each event means, composed from the sources' data and CrowdSec's scenario
  catalogue (ADR 0055, 0056);
- the site's own public addresses, checked against every indicator list, and an
  exposure check with your own Shodan or Censys key (ADR 0057, 0058);
- feed errors in words, with providers' rate limits respected and **Fetch now**;
- the revamped pages and live display, with times in the site's time zone.

**Security:** rc1 logged each HTTP request's full address at INFO. A key written in a
list's address (ThreatFox's `{key}`, for instance) may be in your logs: rotate it.

How the level is computed changed only where a new source produces events: the site's
own address on a list (the existing trigger, level 4), and a KEV vulnerability on a
public address (`exposure.kev_on_public_address`, level 3). Events from the site's own
address no longer count as attacks. Image: `ghcr.io/mmesenasco/teufelsberg:0.2.0-rc2`;
choose it with `TB_IMAGE_TAG=0.2.0-rc2`. The published compose file still defaults to
0.1.0, the last release. Since rc10, HTTP is the default; set `TB_TLS=self-signed` to
stay in HTTPS.

The `TEUFELSBERG_` variable names keep working until 1.0, then stop (ADR 0042): use
`SEETACT_`.

### Added

- CrowdSec events are explained with CrowdSec's public scenario catalogue: label, description, ATT&CK tactics and the CVE a scenario is about. A copy ships in the package (MIT); while a CrowdSec source exists seetact refreshes it once a day from `hub-cdn.crowdsec.net`, and keeps the copy in use when a download fails (ADR 0056).

### Fixed — two overlapping vulnerability evaluations no longer fail
- When a poll and an inventory change evaluate the same product at the same time, both can find the same new CSAF, KEV or EUVD match; the second to record it failed on the unique constraint (`csaf_match.inventory_item_id, csaf_match.tracking_id`), which broke the CI of the `v0.2.0-rc1` tag. Matches are now inserted with "skip if already there" on SQLite and PostgreSQL.

### Added — devices in the configuration file (ADR 0053)
- `sites[].devices` declares devices in the YAML: a name; an address, host name or MAC; a criticality; whether it is reachable from the internet. They are synced at each start, shown as *from the configuration file*, read-only in the UI and the API, and taken back when they leave the file.
- A device the file names that the database cannot place (another device holds its address or MAC) is left out with a notice on the inventory page; seetact still starts.

### Added — devices you declare (ADR 0053)
- Settings → Inventory → *Add a device*: a name, an address, host name or MAC address, a criticality and whether it is reachable from the internet. A device you declare is kept until you remove it, even when no tool mentions it.
- A device's page lets you name, change or remove it; naming a device your tools found keeps it. Declaring an address or MAC already seen takes over that device instead of adding a second one.
- API: `POST /api/v1/assets?site=`, `PATCH` and `DELETE /api/v1/assets/{id}` (scope `admin`), audited with names and addresses as vault tokens. `seetact retention plan` lists declared devices under `kept`, and the retention page says how many there are.

### Changed — the demo's touches are in the product
- The brand texture (irregular radome facets, faint) sits at the right of the top bar and of the live display's head, as on the public demo; it is left out when the system asks for more contrast. The SVG is cleaned of the provenance metadata and of lines out of view (about 13 KB).
- The AI triage on an episode has its own colour (`--ai` tokens): a bordered block, the "AI-generated" label in that colour, the hypothesis in bold, metadata under a rule.
- `docs/development.md` and `docs/design/ui-ia.md`: visual changes start in the product, never only in the demo.

### Changed — a readable attack rhythm, and no caption on the map's inset
- *Attack rhythm, 7 days* fills its tile and is drawn again when the tile changes size; its text is never under 11 pixels (every other day is named when the rows are short). The darkest shade starts at the 95th percentile of the week's busy hours, so one burst no longer turns the rest of the week pale. The scale ends with "highest: 32", the count of the busiest hour, outlined in the grid, with when on hover; "up to N an hour" is gone.
- The enlarged inset of the map has no "Around {site}" caption any more (it covered country labels); the map's description for screen readers names the site.

### Added

- *What it means* on an event that names a CVE says what seetact knows about it: its name and whether it is exploited in the wild (KEV), its EPSS score when kept, and whether a product of your inventory is affected. With no KEV catalogue or an empty inventory it says that it cannot tell, never that you are safe (ADR 0055).

### Added

- Each event page says *What it means*: what happened and what it means for you, composed from the source's own words (IDS rule and class, FortiGate signature and link, Wazuh rule, CrowdSec scenario), from whether it was blocked, the lists that name the address and the CVE it names, with a sentence per category, OpenCanary action and Microsoft 365 event type when nothing else is known. Missing or malformed data never breaks it (ADR 0055). The response guide sits under it, folded unless the event changed the level.

### Added — Exposure check: what the internet sees on your public addresses (ADR 0058)
- New source **Exposure check (Shodan or Censys)**, with your own key. Once a day it reads which ports, services and known vulnerabilities the provider's internet-wide scans found on the site's public addresses. seetact sends nothing to the addresses and asks for no scan.
- The first read is a baseline. Afterwards, a new or closed port and a new vulnerability are events, explained on their page with the provider named. A KEV-listed vulnerability on a public address raises the level to at least 3 for 7 days (`exposure.kev_on_public_address`).
- An address the provider has no data on is said as such, never as "nothing exposed". At most 32 addresses are checked per read. The source's state keeps digests, never the addresses.
- Guide: `docs/integrations/exposure-check.md`.

### Added — Feed errors in words, provider rate limits respected, Fetch now
- A source's last error is said in words with what to do, on its page and in *Needs attention*: the HTTP status the provider answered with (401/403 the key, 404 a moved address, 410 a retired list, 408/504 and 5xx the provider's own problem) instead of "HTTP 429 from the feed". The source keeps the code and status (`last_error_code`, `last_error_status` in the API).
- HTTP 429 from a feed is a rate limit, not a failure: the last good list stays in use, the source is not marked as failing, and it goes stale only if no read succeeds within its expected interval. seetact waits as long as the provider asks (`Retry-After`, at most 24 hours; `retry_after_until` in the API) and at least a full interval.
- A feed never reads earlier than its interval: the random spread is only ever added, and a restart does not read again before the interval since the last good read has passed (a change of options still reads at once).
- **Fetch now** on the page of every source seetact reads itself (indicator lists, TAXII, MISP, KEV, CSAF, EPSS, EUVD, advisories), and `POST /api/v1/sources/{name}/fetch` (`admin`): reads at once, audited as `source.fetch_requested`, refused while the provider asks to wait.

### Security — no request URL in the logs
- The HTTP client libraries logged each request's full address at INFO, so a key a provider wants in the address (an indicator list's `{key}`, ThreatFox's export for instance) reached the logs. They now log only warnings. Rotate a key that was used that way if your logs are kept or shipped elsewhere.

### Added — try an indicator list before you create the source
- *Connect a tool → Indicator feed* has **Try the address**: seetact downloads the list with the form's settings, says how many addresses it would keep and what it would skip, or what went wrong in words (a refused key, a web page instead of the download, a wrong address). Nothing is created; the key is used for the try only.
- It recognises a plain list or a CSV table and the column with the addresses (by header name, a commented header included, or number) and fills them in. The column is now an ordinary field of the form, under Advanced options.
- Clearer explanations for the address, the format and what the list names.

### Security — no redirect with a key in a header
- An indicator feed that sends its key in a header no longer follows a redirect (`redirect_with_key`): the key cannot reach another host.

### Changed — "What is on this list?" asked in words
- The indicator feed's form no longer asks "What the list names" with the values `malicious` and `c2`. It asks "What is on this list?" with two choices and what each leads to: *Addresses known for bad behaviour* (the default: matches are marked, the level changes only through other rules) and *Only command-and-control servers* (a device that contacts one is treated as infected: level 4). The guide has a table on how to choose. The values in the configuration file and the API do not change.
- Plugins can ask any choice in words the same way (`choices_in_words` in `plugins.api`).

### Changed

- The live display's kill chain counts CrowdSec events by the tactics CrowdSec's scenario catalogue names for them (the furthest one, once per event), and shows those tactics as watched; a tactic the event names itself still wins. Scenarios the catalogue does not know stay unmapped (ADR 0056).

### Changed — adding a list marks what it finds instead of flooding Events (ADR 0054)
- When an indicator source (list, TAXII, MISP) adds addresses, the look-back over the last 7 days marks the stored events where they appear (`ioc_match`, `ioc_feeds`, `ioc_on`, and `ioc_listed_at`: the event's page says the list named it later). Inbound activity from a listed address creates no event any more; only an internal host that reached a listed address raises `ioc.seen_before_listing`, as before. The source's page says how many earlier events the last read marked and how many internal hosts had reached a listed address.
- Live display: events that restate stored ones (`ioc.seen_before_listing` and its summary) are left out of the hostile events, addresses, blocked share, hourly chart, weekly rhythm, map and feed. The blocked share shows its unknown part under it ("44% unknown").

### Changed

- The live display keeps attacker colours for the map: a red diamond for a place with an address an indicator list names, a yellow dot for one no list names (only while a list is connected and up to date), a light red dot when there is no list to check against, an amber ring where events were not blocked and a red arrow from the site to a command server. The site is a white ring; countries, the hourly chart, the kill chain, the timeline and the target bars are grey. The summary's map carries `listed`, `open` and `lists` for this.
- "Attack rhythm, 7 days" is now "Activity by hour, 7 days".

### Changed

- The live display's map is now the page's background: the tiles float over it, and its zoom fits the places with events, the site and the addresses your hosts reached into the free area between them, so a quiet part of the world no longer takes the space. The inset of the site's surroundings goes to the free area's emptiest corner, and is left out when there is no room for it. Below 1100 pixels wide the map is a tile again.

### Added

- Each paired screen can show the polar picture instead of the world map: your site at the centre, north up, the countries acting against it by direction and distance (rings at 2,000 and 6,000 km), with the same marks and colours. Choose it per screen in Settings → Displays or with `PATCH /api/v1/displays/{name}`; the change is audited. Signed-in readers can preview it at `/display?picture=polar`. Database migration 0043 adds the display's `picture`.

### Fixed — a new source is not "silent" before it could report
- A source just added or re-enabled (`pending`) no longer degrades the confidence or writes "1 of N sources are silent" in the history before its first fetch or message. It turns `stale`, and counts, once its expected interval passes without a sign of life; the interval now starts when the source was added or changed, not when seetact started, so a source added to an instance that has run for days is not marked stale at the next check. With every source `pending`, as at the first start, the confidence stays `unknown`.
- The list of sources says "waiting for its first report", and *Needs attention* says the source counts as silent only once its interval passes.

### Changed — Connect a tool, step 2
- The three steps are a bar with the current one marked; the page title names the tool.
- *Try the address* comes right after the options it tries, before the advanced ones; *Create* sits after every field instead of floating over them.

### Changed — Overview, Events and History read faster
- *Needs attention*: each item is a title, one line and the way to act on it.
- *Events*: Episodes and Every event as a two-way switch; source and address in one bar, the rarer filters under *More filters*.
- *History*: when nothing weighs on the level it says so in words before the engine's numbers; *Printable report* is a button.

### Changed — Rules: active first, waiting ones grouped by the tool they need
- The active rules are a compact list: title, tactic and id on one line, severity and kind as neutral tags, the guide at the right.
- The waiting rules are grouped by the kind of tool that would unblock them, the largest group first, each with *Connect a tool*; waiting no longer shows in amber.

### Changed — Retention, Displays and Inventory
- *Retention and privacy*: one row per kind of data, the days beside its name and the effect in one line; *Save* at the section's foot.
- *Displays*: the pairing steps as numbered badges, the code field in its own band; the page title stands on the page.
- *Inventory*: *Add a device* is a secondary action beside the main *Add a product*.

### Changed — Site settings read as three clear sections
- *About the site*, *Incident contacts* and *Your domains* are one section each: the label on the left, the field and a short help line on the right, *Save* at the foot of the section.
- The contact form opens inside its section instead of in a box within a box; an empty list says who to add first.

### Changed — a source's page answers "is it working?" first
- Three numbers at the top: the time since its sign of life (heartbeat, read or message), since its last event, and what it brought (events in 24 hours, or the addresses a list holds).
- The state is written next to the name; a source defined in the configuration file shows its settings in words, with the configuration key below each name.

### Added

- The site's own public addresses are checked against every indicator list at each read: an address on a list raises `exposure.compromised.<list>`, which brings the level to at least 4 through the existing trigger, and `exposure.cleared.<list>` follows when the list drops it. The event page explains both (ADR 0057).

### Added

- A site can list its own public addresses (Settings → Site, `sites[].public_addresses`, or the API): only addresses routed on the internet, at most 16. An event from one of them is marked as the site's own: not matched against indicator lists as an attacker, not counted as an attack on the live display, explained as such (ADR 0057).

### Changed — times are shown in the site's time zone
- Every page shows times in the site's time zone (Settings → Site), with the zone's short name where it matters (`17:19 CET`) and the UTC time on hover in event and episode lists; list headings (Today, Yesterday) follow the site's calendar day. A site without a time zone keeps UTC, and the pages say so. The report's findings table now uses the site zone it announces.
- Notifications written for people (email, Teams, Slack, text) give the time in the site's zone with UTC beside it; the JSON payload adds `timezone`, and `at` stays UTC.
- Stored data, the API, exports, the evidence chain, logs and the time base of the level and of correlation stay UTC.

### Added — change a source's options from its page
- A source created in seetact shows **Options** on its page: the same fields, labels and advanced options as the form that created it, filled with the current values. Saving restarts the source with the new options (a list or feed reads again at once). Credentials stay in their own panel and are kept as they are; a concurrent change is refused with a message; sources from the configuration file show their options read-only.
- The audit entry of a change names the options changed (`options`), never their values.

### Changed — the list of sources reads at a glance
- Tools that report to seetact and the threat intelligence and vulnerability feeds are listed apart.
- Each row is one link, says its state in words beside the lamp (OK, Waiting, Silent, Error, Paused), and shows its sign of life: the heartbeat, the last read or message, with the last event below it. A decoy that has been quiet for days no longer reads "last event 11 d ago" next to a green lamp without saying that its heartbeat came two minutes ago.
- The second line says what the source brought instead of repeating its kind: the events of the last 24 hours for a tool, the addresses a list holds for a feed.
- The ATT&CK note sits under the tools, where it applies.
- Filters show their count as a badge; a zero is quiet, and *Needs attention* is amber only when something needs it. Chips, rows, tags and pills have the same 4 px corners as the boxes; a test keeps every radius to the two tokens.

### Changed — AI triage starts from what seetact already knows
- The triage input (`teufelsberg.triage-input/2`) adds, as counts and states only: the actor's earlier events on the site in the 30 days before and when it was first seen, how many other addresses produced the same types of event in the 24 hours up to the episode, earlier dismissals of these types by reason, whether an indicator list matched, was there and did not, or is missing, and whether the episode raised the alert level.
- The triage instructions say how to weigh an episode: a blocked probe from outside with nothing after it is internet background (`benign_scan`); an intrusion attempt needs a reached target, persistence, a correlation, a decoy or an indicator match; no address is called known or malicious without an indicator match; no checks of what the input already shows, no repeat of a guide's steps, and questions only when the answer would change the hypothesis.
- New scenario `open_proxy_probe` for `seetact ai eval`: a single blocked open-proxy probe among many must read as `benign_scan`; the same probe from a listed address, repeated and not blocked, as an intrusion.
- `seetact ai eval` gives each scenario event its outcome where the triage finds it, so the episode's outcome (blocked or not) reaches the model as in production.
- Episode page: each event the triage relied on (`e1`…) links to the event. Where inference ran reads "This follows from the address chosen" on a regional endpoint whose provider reports nothing, and "The provider commits to no location" on a global one.
- Settings → AI: the calls of the month and the average tokens per call (`average_tokens` in the connection's budget).

### Changed — the AI triage knows what a list holds, and the page shows more of it
- The triage input names each indicator list that matched and what it holds (`malicious` or `c2`), and the kinds of tools the site has connected. The instructions say a list of scanners is not an indicator of compromise, that a listed address that only probed from outside and was blocked is background, what `ioc_on` means (inbound or an internal host that reached it), that checks use seetact's pages or the connected tools and never logs the organisation is not shown to have, and that questions never ask what the input says. `would_propose` is "none" when nothing needs doing.
- Episode page: the proposed action in words ("Action it would propose: none needed", nothing is done from it); a second opinion that disagrees, or agrees only on what happened, gets its own block with its summary, checks and action; *What the model saw* unfolds the exact input sent, with aliases only.

### Changed — AI triage knows what the site runs
- The triage input carries the site's inventory: how many products are declared, up to 20 vendors (normalised, the most common first), and for each CVE the episode names (up to five) whether a KEV or EUVD match ties it to a declared product. An empty inventory sends only its count. The core's `known_exploited` mark on an event is now sent too (never the item it names).
- The triage instructions: a blocked exploit attempt for a product or vendor the inventory does not list is background; "not found in the inventory", never "absent"; a CVE matched to the inventory or `known_exploited` makes an intrusion attempt even when blocked.
- Scenarios can declare an inventory (`inventory:` with vendor, product and matched CVEs), read only by `seetact ai eval`. New scenario `exploit_unowned_product`: a blocked Netgear exploit among others alike, with no Netgear in the inventory, must read as `benign_scan`; a blocked attempt on a known-exploited CVE of the site's firewall, as an intrusion.

### Changed — clearer basic elements across the pages
- Cool greys with wider steps, so boxes, lines and fields stand apart; help text larger and lighter (14 px); one style for every section title; page titles stand on the page instead of in a box.
- One meaning per colour: the brand teal marks the main action, the chosen item and links; amber only asks for action; red only reports an error. Waiting rules, severities and "OK" no longer use warning colours.
- Buttons in three kinds: the main action filled, a secondary one outlined, a link-like one as text.
- Notifications and AI: the kinds of channel and the providers are cards with a line each, no longer chips that looked like filters.
- Times, counts and labels in list rows no longer wrap.
- The side menu folds to its icons (*Collapse* at its foot); the choice is kept in the browser.

## 0.2.0rc1 — 2026-12-08
First release candidate of v0.2, still observe-only (ADR 0002): the AI triage of an
episode (ADR 0047), threat intelligence over TAXII and MISP (ADR 0052), products with
CPE and PURL in the inventory (ADR 0051), and a live display readable from across the
room. Nothing in how the level is computed changed since 0.1.0: the AI reads, it never
decides. Image: `ghcr.io/mmesenasco/teufelsberg:0.2.0-rc1`. The published compose file
still defaults to 0.1.0, the last release; choose the candidate with
`TB_IMAGE_TAG=0.2.0-rc1`.

The `TEUFELSBERG_` variable names keep working until 1.0, then stop (ADR 0042): use
`SEETACT_`.

### Changed — ADR 0047: the requester of a triage is a user id
- A manual triage records who asked for it by user id, as every audit entry does, instead of a vault token. The ADR now says so; the code already did.

### Changed — ADR 0048: observation optional; what happens without an answer
- Running the autonomy envelope in observation before going live is optional.
- For each action in the envelope, a person chooses what happens when nobody answers a proposal: nothing runs (the default), the action runs after a delay they set, or it runs at once. Every mode keeps the envelope, the two keys, the caps and the kill switch.

### Added — triage evaluation and audit (v0.2)
- Every shipped scenario now says what a triage should conclude. Two harmless scenarios are new: a research scanner's daily sweep and a backup job retrying an old password. `quiet_network` and `router_probes_decoy` gained labelled episodes.
- `seetact ai eval` reports false alarms (harmless episodes read as an intrusion) and missed intrusions apart, with a table of what came back for each expected hypothesis.
- `seetact ai audit [--since TIME]` checks that no stored triage request holds a clear address, host or account name; it exits with 1 when one does.

### Added — `seetact ai eval`
- Triages the labelled episodes of the shipped scenarios with a connection you choose and scores the hypothesis against the ones each scenario accepts (`triage:` in the scenario's YAML; five scenarios carry six labelled episodes). The calls count in the connection's budget, and the run stops when it is used up. It never runs in CI.
- The episode page says when the triage's connection has used more than 80 % of its monthly budget.

### Added — the AI triage of an episode (ADR 0047)
- When the level rises to 4 or 5, seetact asks the first usable model of the `triage` role to read the episodes behind the rise (at most three, at most 20 per site per hour). An admin can ask for one on any episode: `POST /api/v1/episodes/{event_id}/triage`.
- The answer is a closed schema (summary, hypothesis and confidence, references, checks, questions, the action it would propose), checked again for references outside the input and links, retried once, then recorded as failed. The proposed action is recorded only.
- Every triage and every reason there is none is a record (`GET /api/v1/episodes/{event_id}/triages`) and an `ai.triage` evidence entry with hashes; retention deletes triages with the events. Nothing happens without an AI connection, and the level never depends on a triage.
- Migration `0034` adds `ai_triage`.

### Added — a blind second opinion on each triage (validator)
- With a model in the new `validator` role, each successful triage is followed by an independent one on the same input, without the triage's answer. seetact compares the two (agrees, partly, disagrees) and shows the verdict on the episode page and in `GET /api/v1/episodes/{event_id}/triages` (`validation`).
- Settings → AI warns when the validator uses the same model or provider as the triage.
- Migration `0035` adds `role`, `validates_id` and `verdict` to `ai_triage`. ADR 0047 amended: two roles in v0.2.

### Added — CPEs in the product form (ADR 0051)
- The product form has an *Identifiers* section: *Find CPEs in the NVD dictionary* lists the CPEs for the name you typed, with how many dictionary entries each has and an example, to tick; CPEs can also be typed, one per line. The search goes through seetact, is for admins and is asked at most once a day per name (`GET /api/v1/inventory/cpes`).
- A product's page says, for each KEV match, whether it is certain (NVD lists this version for its CPE), probable (its CPE, version not checked) or by name only, and for each CPE when NVD last answered, or since when it has not.

### Added — CPEs on products: KEV through NVD (ADR 0051)
- A product may carry up to 8 CPEs, without version (`cpes` in the YAML, the CSV import and the API). For each, the KEV feed asks NVD once a day which KEV vulnerabilities concern it and for which versions, so a KEV entry that names the product differently ("FortiOS and FortiProxy", "Multiple Products") still matches.
- With a version declared, NVD's ranges decide: inside a range the match is certain, a version listed as not affected is no match, and one seetact cannot compare is probable. Each match says whether the CPE or only the name made it.
- The request to NVD names the CPE only. An optional NVD API key (`nvd_key_file` on the KEV feed) allows ten times more requests. When NVD cannot be reached, the last answer is used and earlier matches stay; after a week the KEV source reports `nvd_unreachable`.

### Added — CSAF identifiers and PURLs on products (ADR 0051)
- CSAF advisories are read for the CPE and PURL each product carries (`product_identification_helper`, both CPE forms). When one is among a product's CPEs or PURLs, the advisory matches whatever it calls the product, and the version is checked as for an exact name.
- Products take up to 8 PURLs (`pkg:type/namespace/name`, without version or qualifiers) in the YAML, the CSV import, the API and the product form.
- A CSAF match records and shows whether a CPE, a PURL or only the name made it.
- New dependency: `packageurl-python` (MIT), to read package URLs.

### Changed — live display feed
- A burst from one address on one target is one row, whatever its types: the first three types, "+N more" and the count. A C2 contact, a listed address or a severe type in the burst marks the whole row.
- Rows have fixed fields: time, address and country, target, the tool (CrowdSec, FortiGate…) and the types without the vendor's prefix, and on the right the outcome, which is never cut.
- Rows that raised the level, or took part in a correlation, carry a marker on the left and a short text. The summary's new `feed_marks` lists them; the feed gains `short_type` and `tool`.
- Tools have a short name for narrow places (`short_title`).

### Changed — live display layout
- The live display has two columns: the map on the left, sized to its own shape so no empty bands appear beside it, with the kill chain and the timeline under it; the live feed on the right, the full height, with the most targeted under it. The feed's lines have about 50% more room.
- The map leaves out the polar band in the north too (above 75°); a point beyond the shown area sits on its edge. The timeline uses the height of its tile.

### Changed — live display readable from across the room
- When no tool reports ATT&CK tactics, the attack rhythm's heading says *kill chain not watched* in a few words, with the reason behind its (i); the full note moved to the Sources page, where a tool can be connected.
- The attack rhythm names every day, today included, shows a scale from an empty hour to the week's busiest, and its lightest shade stands well apart from an empty hour.
- Larger text for the figures' labels, the map legend, the notes and the feed; times in the normal font, addresses, host names and types in monospace.
- Each source at the foot shows its latest sign of life and its age (*canary ok, 3 min*), or *liveness unknown*; a silent source is filled in amber. The summary's sources gain `alive_at`, `alive_by` and `liveness_known`.

### Added — the episode page
- `/episodes/{event id}`: an episode, named by any of its events, with its events and its guide. *Open the episode* in the event list and *its episode* on an event lead to it.
- Once an AI connection exists, the page shows the episode's AI triages: the answer labelled *AI-generated, may be wrong*, the model, where inference ran and whether the provider confirmed it, tokens and estimated cost, the addresses and names behind the aliases (accounts stay aliases), or why there is no triage. Admins can ask for a triage there; the page reloads until it is done. The proposed action is not shown.

### Added — what an indicator feed kept and skipped (ADR 0052)
- The page of an indicator feed (`ioc-feed`, `taxii-feed`, `misp-feed`) says how many addresses the last good read kept, how many of them are command-and-control servers, and what it skipped by reason: domains, URLs, file hashes, private or reserved addresses, networks too wide, unreadable values, attributes not marked for detection, revoked or expired indicators. Counts only, never the indicators.
- `GET /api/v1/sources/{name}` returns the same counts under `indicators` for these sources.
- An indicator list of kind C2 now stores each of its addresses as a C2 server, as TAXII and MISP feeds of that kind already did.

### Fixed — History: a rise caused by a correlation names the pattern
- When a correlation hit triggered a rise (for example *attack.late_tactic*), History said "the event is no longer kept": a hit lives in the engine's input log, not in the event table. It now names the pattern and how many events formed it, links its response guide and opens an event of the pattern while one is kept.

### Added — declare and change products through the API
- `POST /api/v1/inventory/items` adds a product (origin `manual`) and `PATCH /api/v1/inventory/items/{id}` changes one added here or imported, with `If-Match` on its revision. Products from the configuration file stay read-only.
- `GET /api/v1/inventory/items/{id}` shows a product with its KEV, EUVD and CSAF matches, whether each catalogue has evaluated it, and how many catalogue entries carry its names, so a name no catalogue uses is visible.
- `GET /api/v1/inventory/names?q=` suggests the vendor and product names the site's KEV, EUVD and CSAF feeds use, with their number of entries; each poll refreshes them.
- A new name, alias or version drops the product's matches and starts a new baseline. After any change the site's feeds evaluate again at once, from the data they already hold.

### Added — products in Settings → Inventory
- **Add a product** opens a form with every field matching uses: vendor, product, version, other names, reachable from the internet, and the addresses and host names it runs on. While you type, it suggests the vendor and product names the site's KEV, EUVD and CSAF feeds use, and says how many of their entries use the name you chose.
- Each product has its own page: its KEV, EUVD and CSAF matches with links, whether the version was confirmed, and, when a catalogue has no match, why (no such feed on the site, not evaluated yet, a name the catalogue does not use, or a version it does not list as affected).
- Products added here or imported can be changed and removed; a new name or version starts the matching again from one summary per catalogue. Products in the configuration file are shown read-only.

### Added — what threat intelligence says about a match (ADR 0052)
- TAXII and MISP sources now keep each indicator's context: confidence, labels, linked malware, actors or campaigns, a title and first seen. An event whose address is listed shows them in a *Threat intelligence* line.
- The AI triage receives the confidence, labels and linked names of a match as structured fields, never the title. The context never changes the level.

### Changed — indicator matches are visible
- Events and episodes that an indicator feed lists carry a *listed by <feed>* label in the event lists, the episodes and the episode page; *C2, listed by <feed>* when an internal machine reached a listed command-and-control server.
- An event's page says it in one sentence under *Threat intelligence* instead of the raw `ioc_match`, `ioc_feeds` and `ioc_on` attributes.
- An attribute that holds a list reads as its items (`alpha, beta`), no longer as Python writes a list.

### Added — threat intelligence from MISP (ADR 0052)
- A new source, *Threat intelligence from MISP* (`misp-feed`), reads published address attributes marked for detection from a MISP instance you have an account on, with your key. They are matched like an indicator feed's, with the 7-day look-back.
- It reads attributes from the last 90 days by default, with optional tags to require or leave out. Attributes with a C2 tag (`kill-chain:Command and Control` by default) mark their addresses as C2. Nothing is sent back to MISP.

### Added — threat intelligence over TAXII 2.1 (ADR 0052)
- A new source, *Threat intelligence over TAXII 2.1* (`taxii-feed`), reads the STIX indicators of a TAXII 2.1 collection with your own credentials (HTTP basic or a key header), as national CERTs, ISACs and OpenCTI share them. Their addresses are matched like an indicator feed's, with the 7-day look-back.
- After the first read only new indicators are fetched, and everything again daily. Revoked and expired indicators leave the list, and an indicator in the command-and-control phase marks its addresses as C2.
- Indicator feeds now keep, per address, whether it is a C2 server.
- New dependency: `stix2-patterns` (BSD-3-Clause, OASIS), with `antlr4-python3-runtime` (BSD).

## 0.1.0 — 2026-12-07
First release of seetact, observe-only (ADR 0002): it reads your security tools and
changes nothing on them. Image: `ghcr.io/mmesenasco/teufelsberg:0.1.0` (also `:0.1` and
`:latest`), amd64 and arm64.

What 0.1.0 does, in short:
- **Reads your tools:** CrowdSec, OpenCanary, Suricata, Wazuh, Fortinet FortiGate,
  OPNsense, Sophos Firewall, WatchGuard Firebox, SonicWall, VMware ESXi, Veeam Backup &
  Replication, Microsoft 365, any device that sends syslog and any tool that sends JSON;
  feeds for known-exploited vulnerabilities (CISA KEV, ENISA EUVD), EPSS, vendor and
  CERT advisories, and your own indicator lists.
- **An alert level from 1 to 5 with its reasons,** computed the same way every time and
  replayable, with a confidence state beside it: a source that goes quiet lowers the
  confidence, it never makes the situation look calmer.
- **Correlation** of what several tools see, with a response guide for each pattern.
- **Notifications** (webhook, Teams, Slack, email), a live display for a wall screen,
  an inventory of the devices your tools name, exports and a tamper-evident record of
  every level change.

The `TEUFELSBERG_` variable names keep working until 1.0, then stop (ADR 0042): use
`SEETACT_`.

### Fixed — EUVD versions no product version could match
- An EUVD range with an end only (`< 3.3`, `<= 2.1`, about one product in twelve in the exploited list) was read as a single version, so an affected version was taken as not affected. It is now compared as "before 3.3".
- Text that holds no version (`n/a`, `-`, `all versions`, `Kernel`, `0 <publication`) could rule a product out; it now gives a match whose version is not certain.

