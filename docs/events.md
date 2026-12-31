# Events

An event is one finding from one of your tools, normalized (category, type, severity, actor, target, attributes) and kept for `retention.events_days` (30 by default). seetact is not a SIEM (ADR 0013): it keeps the findings it correlates, not general logs.

## Event types
The type names what kind of finding it is, as `<plugin>.<kind>` with at most two more parts: `fortigate.ips`, `fortigate.av.passed`, `sophos.waf.sql_injection`. Exceptions (ADR 0038) and correlation rules (ADR 0019) compare it exactly, so it stays stable:
- lower case, words joined by underscores, parts by dots (`fortigate.virtual_patch`, not `fortigate.virtual-patch`);
- never a signature, virus, threat or rule name: those are attributes (`attack`, `signature_id`, `virus`, `sid`…). Thousands of IPS signatures are one type, `fortigate.ips`;
- a vendor value enters the type only from a small fixed set (a WAF event subtype, an HA log description), normalized.

First-party collectors follow these rules, and a test checks them. The generic webhook and syslog presets build the type from your mapping (`type: {path, prefix}`): choose a field with few values. Events stored before 2026-11-27 keep the types they had (for example `fortigate.ips.<signature>`).

## API
All endpoints need the `read` scope (ADR 0015). Event fields come from your tools and, through them, from attackers. They are returned as JSON data, and clients must show them as text.

- **`GET /api/v1/events`** lists events, the most recent occurrence first (`last_seen_at`). Identical events within a source's `dedup_window_s` (5 minutes by default) are merged into one event: `count` says how many there were, `received_at` is the first and `last_seen_at` the last. A repeat therefore moves its event back to the top of the list instead of adding a row.
  - **Filters:** `site`, `source` (name), `category`, `actor`, `target`, `min_severity` (0–100), `about` (`all`, the default; `tools`, the events of your sources only; `seetact`, the events about seetact itself only), and `since` and `until` (ISO 8601). An event is in the window when it occurred in it at least once: last seen at or after `since`, first received at or before `until`.
  - **Paging:** `limit` (1–200, default 50). The answer is `{"items": [...], "next": cursor}`; pass `next` as `before` for the following page.
  - An unknown site or source gives `404`; a malformed time or cursor gives `422`.
  - Each event carries `outcome`: `blocked` or `not_blocked` when the source said so, `seen` when the source only watches and cannot know what another tool did next (an intrusion detection engine that has blocked nothing in the last day), otherwise `null` (unknown, never read as blocked). Firewalls and IPS set `blocked`; Suricata EVE `action: allowed` is `not_blocked`, or `seen` when it only watches; for CrowdSec, a `ban` decision is `blocked` (your bouncers enforce it), an alert without remediation or a simulated one is `not_blocked`, and a captcha decision stays unknown. An active CrowdSec ban on the address of another tool's event is shown on its page and never changes its outcome ([CrowdSec](integrations/crowdsec.md#an-active-ban-beside-an-event)).
  - Each event carries `reach`: how far it says someone got ([ADR 0076](adr/0076-reach-and-visibility.md)). `knock`, someone tried from outside and nothing shows an effect; `aimed`, the attempt has to do with your site (a known-exploited vulnerability that machine has, a decoy, many tries on one sign-in); `inside`, a sign inside the network or a sign-in that should not have worked; `advancing`, someone moves or does damage. `null` means that seetact cannot say, never that it is harmless. The level counts by it ([how](engine.md#what-counts-as-evidence)).
- **`GET /api/v1/events/{id}`** returns one event with:
  - `source_class` and `source_reliability`;
  - `influence`: how the event affected the level, made of
    - `triggers`: the active triggers it fired;
    - `signal`: its signal in the live explanation (dimension, entity, decayed score), or null once it has decayed away;
    - `level_changes`: the level changes that listed it among their top contributions, with its rank;
    - `correlations`: the correlation patterns it was part of (rule, title, time, severity, number of events), read from the input log;
  - `retention`: when the event and its raw body will be deleted (`event_until`, `raw_until`);
  - `raw`: whether the raw body is still kept.
- **`GET /api/v1/episodes`** groups events into episodes ([ADR 0037](adr/0037-episodes.md)): the events of one actor on one site, each within 15 minutes of the previous one, by the time they happened as their tool says (by the time they arrived, when a tool's clock cannot be believed). Source, type and target may differ; an event without an actor is an episode of its own. Episodes are computed when read and never stored: the level, dedup and correlation do not see them. An admin can ask the AI triage to read one (`POST /api/v1/episodes/{event_id}/triage`, see [ai.md](ai.md)).
  - **Window:** `since` and `until` (default: the 24 hours before now; at most 7 days), read up to 5 000 events. The answer is `{"items": [...], "since", "until", "older", "truncated", "correlations_complete"}`; pass `older` as `until` for the previous window. `truncated: true` means a bound cut something.
  - **Filters:** the same as `/api/v1/events`; `limit` (1–200, default 50) episodes.
  - **`request_types`:** the types of the episode whose events are all requests an outside address sent. The pages name them as such: *Trojan-like request*, not *A network trojan was detected*, since no machine of the site has one.
  - **Each episode:** `id` (derived from the first of its events to arrive), `first_event_id` (that event: a late one never renames the episode), `site`, `actor`, `first_seen_at`, `last_seen_at`, `events`, `count`, `types`, `categories`, `targets`, `sources` (up to 10 each), `max_severity`, `outcome` (`blocked` when every event of a source that could stop it was reported blocked, `not_blocked` as soon as one was not, `seen` when only watching sources saw it, otherwise `null`), `seen_by` (each source with its `events` and `outcome`), `machines` (the named devices it reached, each with `id`, `name` and the `targets` that are its names), `served_by` (for a target a device serves from behind a proxy, `site` and `by`), `reach` (the furthest of its events, leaving out dismissed and expected ones), `dismissed` (how many), `correlations` (the patterns any of its events were part of), `may_start_earlier` and `may_continue_later` (near an edge of the window), and its events as `items`, each with `happened_at` when it arrived at least 5 minutes late (up to 50, newest first; `items_truncated`).
- **`POST /api/v1/events/{id}/dismiss`** (scope `operate`: analysts and admins, ADR 0062): dismiss the event as `test`, `false_positive` or `authorized_activity`, with a `reason` (3 to 500 characters), and optionally `related` events from the same address on the same source within an hour. It answers `409` if the event is already dismissed. See `docs/engine.md`, Dismissing an event.
- **`GET /api/v1/events/{id}/identities`** (scope `identity`; admins hold it): the accounts an identity source named in the event, as `{"identities": {"upn": "..."}, "erased": []}`. Every call is audited (`identity.resolved`, with the event and the vault tokens, never the values). A value retention has erased comes back as `null` and is listed in `erased`; an event that names no account gives `404`.
- **`GET /api/v1/events/{id}/raw`** returns what the source sent, as `{"content": "...", "truncated": false}`. It gives `404` when nothing is kept. A body over the size cap is replaced at ingest by its size, hash and a prefix (`truncated: true`).

A correlation hit records the events that formed it (`members` on its engine input). The level engine never reads that list; it is kept only so that an event can show the patterns it was part of. Hits recorded before this was added have no members.

## In the UI
- **Campaigns** ([ADR 0077](adr/0077-campaigns.md)): episodes tied by declared reasons, worked out once a minute.
  - `GET /api/v1/campaigns` (`site`, `since`, `limit` up to 100): the most recently active first, each with `episodes`, `events`, `actors`, `actor_count`, `targets`, `machines`, `types`, `sources`, `outcome`, `reach`, `first_seen_at`, `last_seen_at`.
  - `GET /api/v1/campaigns/{id}`: the same, with its `members`: the episodes, newest first, each with `founder`, `why` (`kind`, `text`, `values`) and `added_by` (`rules` or `person`).
  - On each episode: `campaign` (`id`, `episodes`, `why`) or null, and `related`, at most three episodes it may be related to, with `why`.
  - `POST /api/v1/episodes/{event_id}/relations` with `other` (an event of the other episode) and `same`: one story, or not related. `DELETE /api/v1/campaigns/{id}/episodes/{event_id}` takes one out. Both need `operate` and stand over the rules.
  - In the interface: a campaign is one row in *Events* and on the Overview, its episodes inside it. In every list the title of a row opens its page, and the line of counts unfolds what is inside. Its page, `/campaigns/{id}`, shows when each episode fell, who, on what and which tools saw it, why each episode is there, and starts one case for all of it (up to 50 episodes; one already in another open case stays there). The page of an episode that may be related to another asks: *Same story* or *Not related*.
  - Rows and titles name an event type in words (`suricata.web_application_attack`: *Web application attack*); the tool's own name is on hover, on the event's page and in the API.
- **The page of an event, of an episode and of a campaign starts with *What to do next*.** Decisions are taken on the episode: the event sends there, the campaign names its most serious episode (the one that got furthest, then the most severe, then the newest) and says which cases hold its episodes. The path above the page, *Events / Campaign / Episode / Event*, leads back up.
- **An episode's page answers "Is it a real problem?"** in one panel, from what seetact holds: what happened, who it is, whether the address was seen before (earlier events and cases), whether it is on an indicator list, whether other addresses did the same within 24 hours, and whether it concerns the site (the declared products that a CVE or the text of the matched rule names, the target, what is open to the internet). No AI model is asked, nothing leaves seetact and nothing is stored. When seetact cannot tell, the line says so and why: no list connected, a list out of date, an empty inventory. The same answers come from `GET /api/v1/episodes/{event_id}/assessment` (scope `read`; any event of the episode; `teufelsberg.assessment/1`).
- The Events page and the overview show **episodes** by default: one row per visit, with its actor, its scenarios and targets, the highest severity and the combined outcome; open it to see its events. *Every event* lists them one by one, as before.
- **Neighbouring addresses** (ADR 0070): scans often come from several addresses of one network in the same minutes. On the Events page, episodes of outside addresses that share an organisation (or, without one, a /24, a /48 in IPv6), overlap within 10 minutes and share a target or a type show as one row: "4 addresses of Example Hosting, LLC (AS64500): http-probing…", with its episodes inside, none hidden. When one of them was not blocked, the row says so. The site's own addresses and CDN or proxy addresses are never grouped. Groups are worked out when the page is read: episodes, the level, the confidence and the correlations do not change.
- Lists group events under day headings (Today, Yesterday, then the date) and show the time of each; elsewhere a time older than today always carries its date. Days and times are in UTC.
- Severity is shown as a band, as correlation rules name it: informational (below 20), low (20–39), medium (40–69), high (70–89), critical (90 and above). The number is in the tooltip and on the event page.
- A badge says how far someone got: *tried from outside* (on the event and episode pages only), *aimed at you*, *sign inside*, *moving or doing damage*. No badge: seetact cannot say.
- A `blocked` or `not blocked` badge appears when `outcome` is known.
- The catch-all host of Nginx Proxy Manager (`localhost-nginx-proxy-manager`) is shown as "the proxy's default host": requests to the proxy's address or with an unknown host name, not to one of your sites.

## What an event means
Each event page has a *What it means* box (ADR 0055), on the right above the response guide. It says what happened and what it means for you, from:
- the source's own words, labelled as theirs: the IDS rule and its class (Suricata, OPNsense), the FortiGate signature with the vendor's link, the Wazuh rule description, the CrowdSec scenario with its label and description from CrowdSec's catalogue (ADR 0056), ATT&CK tactics in words;
- seetact's facts: blocked, not blocked, or not known; the indicator lists that name the address; the CVE the event names, and what seetact knows about it: its name and whether it is exploited in the wild (from the KEV catalogue, once the `kev` feed has read it), its EPSS score when one is kept, and whether a product of your inventory is affected (KEV and EUVD matches). Without a catalogue or an inventory it says so, and claims nothing about your products;
- a sentence per event category, per OpenCanary action, per Microsoft 365 event type and per type of action on seetact itself when there is nothing else.

Missing or malformed data never breaks it: the category's sentence is always there. It names no people or addresses and never changes the level.

## Events about seetact itself
seetact also reports actions on itself (ADR 0065), as events of the category `self` from an internal source per site, `seetact.<site>`. That source is not listed with your sources and cannot be changed, paused or retired; it has no freshness and never counts towards confidence.

Only two kinds of action are events: **attempts** (someone trying to get in) and **changes that let seetact, or whoever holds a session, do more**. Ordinary administration stays in the audit only: credentials, AI connections, a responder's settings, autonomy made narrower, actions stopped.

| Type | When |
|---|---|
| `seetact.signin.failures` | at least 5 failed or refused sign-ins, wrong second-factor codes or failed single sign-ons in 15 minutes, for one account or from one address; later failures in the burst add to the event's count |
| `seetact.signin.new_place` | a successful sign-in from a network (IPv4 /24, IPv6 /56) the person has not used in 90 days, when they have signed in from another one in that time |
| `seetact.admin.created` | a new admin, or a person made admin of all sites or of a site |
| `seetact.token.admin_created` | an API token with the `admin` scope |
| `seetact.break_glass.used` | an emergency account used |
| `seetact.second_factor.removed` | a second factor turned off by its owner, or reset by an admin |
| `seetact.access.changed` | sign-in with a password turned on or off; single sign-on changed or removed |
| `seetact.vault.key_changed` | the vault key rotated, adopted or split in shares |
| `seetact.vault.recovery_used` | seetact started with the recovery share of a split vault key (ADR 0069) |
| `seetact.backup.restored` | a backup restored |
| `seetact.notify.channel_changed` | a notification channel changed or removed |
| `seetact.responder.armed` | a responder (an actuator, ADR 0072) that can now act for real: enabled while not in dry run, or its dry run turned off while enabled, on its site |
| `seetact.actions.resumed` | the kill switch of approved actions turned back on |
| `seetact.autonomy.widened` | what seetact may do on its own (an autonomy envelope, ADR 0048) widened, on its site: a mode that acts sooner, or, while it acts, a lower level, a shorter delay, a longer duration or a higher limit |
| `seetact.decoy.used` | a decoy API token presented, a sign-in tried with a decoy account, or a decoy source resumed (`docs/hardening.md`); counted within 15 minutes |

- They come from the audit chain, so actions taken from the command line are reported too, within a few seconds. History before the first start of this version is not reported.
- An event about an account goes to that account's sites; everything else goes to every site.
- They **never change the level** and are never correlated, except `seetact.decoy.used`, which raises it to at least 4 on every site for 24 hours. They are always notified (`docs/notifications.md`), and the Overview lists the last 7 days' under *Needs attention* until they are dismissed: one line per type, folded into one line, *Changes to seetact itself*, when there are several types. An admin of the site can *Mark as explained* a type with a reason: every undismissed event of that type in the last 7 days is dismissed as authorised activity, each with its own audit entry (`POST /sites/{site}/self-changes/explain`, at most 200 at a time). A new change raises the line again; nothing silences them for a time.
- Personal data follows the rules below: the address is the event's actor, a name tried at sign-in is a pseudonym, an existing account a vault token. The networks people sign in from are kept as keyed hashes for 90 days, forgotten when the person is erased or the vault key changes.
- No tool can send events of this category: the ingest pipeline refuses them.
- **They never look like an event of your tools.**
  - In the events list they have a neutral band, a cog, the label *Attempt on seetact* or *Change to seetact*, their sentence instead of their type, and, for an administrator, a link to the audit, which says who did it.
  - The filter *Events of* shows your tools and seetact, your tools only, or seetact itself only; the API takes `about=tools` or `about=seetact`.
  - The Overview's *Recent events* lists your tools only.
  - The live display leaves them out of its feed and counters and says on one line how many are not dismissed.
- Events stored before 16 December 2026 keep their types (`seetact.credential.changed`, `seetact.responder.changed`, `seetact.autonomy.changed`, `seetact.actions.switch_changed`): dismiss them, or they leave with the events' retention.

## Raw bodies
Raw bodies are kept for `retention.raw_days` (3 by default), and only for sources whose plugin keeps them. Each source can override this with `store_raw`. The OpenCanary plugin keeps none by default, because decoy payloads contain the passwords attackers tried.

## Personal data
Addresses and usernames are personal data (ADR 0012). The event table keeps addresses in clear for its retention period, and only signed-in users and tokens with `read` can see them. The evidence chain never holds them in clear.

Usernames come in two forms:
- **Pseudonyms** (`<name>_pseudonym`): attempted usernames on a honeypot or a firewall. A keyed hash groups the attempts; nobody can turn it back into a name.
- **Accounts** (`<name>_ref`, ADR 0034): accounts that identity sources name, such as the mailbox of a risky sign-in. The event holds a vault token; people with the `identity` scope can see the value (the event page has a *Show accounts* button), each view is audited, and retention erases the value. The same account always gets the same token, so two accounts are two events and correlation can group by account without seeing it.
