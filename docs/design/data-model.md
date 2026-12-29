# Data model

Status: Accepted, kept in step with the code
References: ADR 0002, 0004, 0005, 0006, 0008, 0011, 0012

## Principles

- One SQLite database by default; SQL kept portable and tested on PostgreSQL in CI.
- Every row belongs to a `site`; v0.1 creates a single implicit default site.
- All timestamps are UTC. The level engine's time base is `received_at` (trusted, set by Teufelsberg); `observed_at` comes from the source, may be skewed or attacker-influenced, and is used for display only. Correlation windows and ordering also use `received_at` (ADR 0019).
- **Evidence records are immutable** (ADR 0012): `audit_entry`, `level_change` and `confidence_change` are never updated, and are hash-chained. They never contain personal data in clear — only tokens pointing into the `personal_data` vault, whose values are erased on schedule. Erasure happens in the vault, never in evidence rows.
- Operational tables (`event`, `signal`, raw payloads) hold data in clear for a short retention and are deleted, not rewritten.
- Tables for later features (Incident, Action, AI roles) are **not created** in v0.1, but keys and enums are chosen so they can be added with additive Alembic migrations only.

## OCSF alignment (open question 1)

**Decision: minimal OCSF-aligned subset, not full OCSF** (v0.1; ADR 0026
plans the step to OCSF classes in v1.0).

Field names for the normalized Event follow OCSF (Apache-2.0) where an OCSF
attribute exists and is a strict 1:1 match: `observed_at` (`time` semantics),
`category`, `type`, `severity_id` mapped to a 0–100 `severity` (Teufelsberg
scale), `actor` (`src_endpoint`), `target` (`dst_endpoint`). Attributes that
OCSF models as nested objects are flattened into the `attributes` JSON.
A mapping table (`ocsf attribute → Teufelsberg field`) is documented so a
future export/conversion layer is mechanical. We do not adopt OCSF class
UIDs or the full taxonomy; `category`/`type` are strings with a controlled
vocabulary validated in code; collector-specific details stay in `attributes`.

Rationale: full OCSF is overweight for v0.1, but aligning key names now avoids
a painful rename later and keeps the door open to OCSF import/export.

## Entities (implemented in v0.1)

### site
| Column | Type | Notes |
|---|---|---|
| id | UUID (stored as text, UUID4) | PK |
| name | text | unique |
| internal_networks | JSON | list of CIDRs defining "LAN" for this site; validated at load |
| protected_ranges | JSON | list of CIDRs/IPs never to be targeted (admin IPs, gateways); reused by the ADR 0007 allowlist |
| vault_key_id | text | reference to the current HMAC key used for vault lookups (key material lives in the secret store, not in the DB). Implemented as the `vault_meta` check value (see the vault) |
| created_at | timestamptz | |

A default site is created at first start from config (`sites.default`). No UI
for site management in v0.1; networks are set in YAML.

### source
A configured connector instance (ADR 0006).

| Column | Type | Notes |
|---|---|---|
| id | UUID | PK |
| site_id | | FK → site |
| plugin_type | text | entry-point name, e.g. `crowdsec_notify`, `crowdsec_lapi` |
| role | text enum | collector / enricher / actuator / notifier (v0.1: collector only) |
| mode | text enum | push / pull / stream |
| config_ref | text | the source name (unique across both origins); **no secrets stored here** |
| origin | text enum | `config` (YAML, read-only through the API) / `runtime` (API or CLI), ADR 0020 |
| definition | JSON | the source settings without secrets: authoritative for runtime sources, a snapshot of the YAML for config sources |
| revision | int | +1 on every change; the API's `ETag` (`If-Match` → 412 when stale) |
| created_by, updated_at | | `config`, `cli` or a user id; time of the last change |
| expected_freshness_s | int | maximum silence before the source counts as stale |
| status | text enum | pending (never seen yet) / ok / stale / error / disabled (paused) / retired (removed) |
| last_event_at | timestamptz | `received_at` of the last accepted event |
| last_success_at | timestamptz | last successful poll or authenticated push (heartbeats count) |
| last_error_at | timestamptz | nullable |
| last_error | text | nullable; plugin text, IP-redacted and truncated to 500 chars. The evidence chain records only the plugin's error code (`source.status_changed`), never this text |
| last_rejected_at | timestamptz | nullable; last refused push (onboarding status). Written at most once per 10 s per source for the same reason |
| last_rejection | text | nullable; the rejection reason code (`malformed_token`, `ip_not_allowed`, …) |
| last_rejection_ip | text | nullable; address the refused push came from (personal data, operational only). All three are cleared by the next accepted push; the evidence of the rejection is the `ingest.rejected` audit entry, with the address as a vault token |

`stale` is computed from `last_success_at` against `expected_freshness_s`, so a
quiet but healthy source (heartbeats arriving, no events) is not stale. Push
sources without a native heartbeat get a conservative default freshness and a
documented recommendation (e.g. CrowdSec heartbeat alert, OpenCanary
`device.heartbeat`-style periodic event where available).

**Lifecycle (ADR 0020).** Source rows are never deleted: events, rollups and
evidence reference them by id. One lifecycle covers both origins:

- **added**: a new name in the YAML, or `POST /api/v1/sources` (`teufelsberg
  source create`), creates a row (`pending`) and `source.added`.
- **disabled** is a pause: `enabled: false` in the YAML, or `PATCH
  {"enabled": false}`. The definition and tokens are kept; the endpoint
  answers 401 and the plugin stops (`source.disabled`). Switching it back on
  resumes (`source.reenabled`).
- **retired** means removed: a name that disappears from the YAML, or `DELETE`
  on a runtime source. The endpoint answers 401, the plugin stops, its ingest
  tokens are revoked (each one audited), history stays, and the source is
  hidden unless `?include=retired` (`source.retired`).
- **restored**: a YAML name that reappears comes back on the same row
  automatically; a runtime source only with `POST …/restore`
  (`source.restored`). Old tokens stay revoked.
- **Names stay reserved** while retired. A YAML source whose name belongs to a
  runtime source stops startup with one line; the API answers 409.
- A **rename is a removal plus an addition**: keep the name to keep the history.
- To pause a source, use `enabled: false`: removing it from the YAML retires it
  and revokes its tokens.

Every entry goes on the site's chain with origin, actor and revision. Option
**values** are never recorded, only the names of the fields changed.

### event
| Column | Type | Notes |
|---|---|---|
| id | UUID | PK |
| site_id | | FK → site, indexed |
| source_id | | FK → source, indexed |
| observed_at | timestamptz | from the source system |
| received_at | timestamptz | set by Teufelsberg at ingest; engine time base |
| last_seen_at | timestamptz | `received_at` of the latest duplicate/aggregated occurrence |
| count | int | Teufelsberg occurrences folded into this row (dedup **or** flood aggregation, never both — see Ingestion pipeline), ≥ 1. Source-native counters (e.g. CrowdSec `events_count`) are **not** merged here; they stay in `attributes.native_count` |
| aggregated | bool | true if the row is a flood summary (see Ingestion limits) |
| category | text | controlled vocabulary (see below) |
| type | text | controlled per category |
| severity | int 0–100 | 0 = unknown/informational |
| actor | text | e.g. source IP, normalized; personal data |
| actor_internal | bool | actor inside `site.internal_networks`, computed **once at ingest and frozen**; later network changes do not reclassify old events |
| config_version | text | hash of the site config active at ingest (networks, collector mapping) |
| peer | text | the external address involved (ADR 0040): the actor when it is outside the site's networks, else the address the actor reached (`EventIn.destination`, from firewall and IDS detections); computed once at ingest; personal data handled like `actor` |
| target | text | asset/service reference. For sources whose targets are host names the client chose (CrowdSec), only a recognised name (site `domains`, inventory host names); otherwise null, with `attributes.requested_host` and `attributes.target_unverified` (ADR 0022, amended); a requested name like one of the site's domains also gets `attributes.lookalike_of` (the domain) and `attributes.lookalike_kind` (`homoglyph`, `typo`, `tld`, `embedded`), set only by the core and part of the deduplication key |
| attributes | JSON | size-limited (16 KiB); attacker-controlled strings kept as data, never rendered unescaped. Personal values other than the actor (e.g. an attempted username) arrive in `EventIn.personal` and are stored only as `<name>_pseudonym`: a keyed hash (vault key, per site), stable for the same value, with no clear value anywhere |
| dedup_key | text | indexed; hash of (source, category, type, actor, target, and the peer when it is not the actor), plus the meaning attributes when present (`outcome`, `change`, `sensor_state`, `decoy_credential`, `c2_connection`, `ioc_match`, `transfer_tool`), so events that differ in meaning are never merged |
| raw_ref | text | nullable; reference to raw payload (see below) |
| dismissed_at, dismissed_by, dismissed_category, dismissed_reason | | set when a person dismisses the event (ADR 0030); the decision itself is on the audit chain. A dismissed event never absorbs new occurrences (dedup and aggregation skip it) |
| expected_by | text | nullable; the scoped exception the event matched (ADR 0038). It added no signal or trigger; the id stays after the exception ends |

Indexes: (site_id, received_at), (dedup_key, last_seen_at), (last_seen_at, id), (category), (actor), (peer).

**Deduplication (sliding window):** an incoming event whose `dedup_key`
matches an existing non-aggregated event with `last_seen_at` within the
source's `dedup_window_s` (default 300 s) increments `count` and updates
`last_seen_at` instead of inserting. This avoids the boundary misses of fixed
time buckets. The engine sees `count`, so repetition still raises scores.
Dedup and flood aggregation never both apply to the same occurrence; the
order is fixed in "Ingestion pipeline".

**Native counts:** collectors whose sources already group occurrences
(CrowdSec alerts are buckets of many log events) map one source record to one
Teufelsberg event with `count = 1` and put the source's own counter in
`attributes.native_count`. Rules must reference `native_count` explicitly if
they want it; nothing is multiplied implicitly. Each collector documents its
mapping.

Controlled vocabulary (v0.1): categories `authentication`, `network`,
`malware`, `vulnerability`, `honeypot`, `system`. Enforced in code, extended
via plugins; an unknown category from a mapping config is rejected at ingest
with an audit entry, never silently coerced (determinism, ADR 0005).

### inventory_item
| Column | Type | Notes |
|---|---|---|
| id | UUID | PK |
| site_id | | FK |
| vendor | text | lowercased for matching |
| product | text | lowercased for matching |
| version | text | nullable |
| aliases | JSON | list of {vendor, product} alternate names for KEV matching |
| exposed | bool | reachable from the internet (declared) |
| addresses | JSON | addresses the product runs on, binding it to assets (ADR 0035); personal data |
| hostnames | JSON | host names the product runs on, lowercased; personal data |
| origin | text | `config` (the YAML, authoritative for its items), `import` (CSV) or `manual` (added through the API or the page) |
| revision | int | bumped by each change through the API; `PATCH` with an older `If-Match` is refused (412) |
| cpes | JSON | CPE 2.3 formatted strings without version, at most 8 (ADR 0051); part of the identity, like the aliases |
| purls | JSON | PURLs as `pkg:type/namespace/name` (no version, qualifiers or subpath), at most 8 (ADR 0051); part of the identity |

Declared per site in the YAML (`sites[].inventory`) and synced at startup:
identity is (vendor, product) after normalisation (lowercase, single spaces),
so a duplicate in the file is a configuration error. A new item is
`inventory.added`; a changed version or alias list, `inventory.updated`; an
item no longer declared is deleted with its `kev_match`, `csaf_match` and `epss_score` rows,
`inventory.removed`. Readable at `GET /api/v1/inventory[?site=]` (scope
`read`). Products imported from CSV (origin `import`, ADR 0035) are added or
updated by the import and removed one by one (`DELETE /api/v1/inventory/{id}`,
scope `admin`); the sync never touches them, except that a product the YAML
starts declaring becomes a `config` item. In audit entries, `addresses` and
`hostnames` are vault tokens.

Products added by a person (origin `manual`, `POST /api/v1/inventory/items`, scope
`admin`) and imported ones can be changed (`PATCH /api/v1/inventory/items/{id}`) and
removed; `GET /api/v1/inventory/items/{id}` (scope `read`) shows a product with its
matches, whether each catalogue has evaluated it, and how many catalogue entries carry
its names. A change of vendor, product, aliases or version deletes the product's
matches and clears its `*_evaluated_at`: the next evaluation is a baseline, one summary
event per catalogue (`inventory.updated` with `rebaselined: true`). After any change the
site's feeds evaluate again at once with the data they already hold, without fetching
and without counting it as a sign of life.

### nvd_cpe_cache
NVD's answer for one CPE of the site's products (ADR 0051): the KEV CVEs that concern it,
with the version ranges NVD lists for the vulnerable configurations naming the CPE
(`cves`: CVE -> list of `{version}` or `{start, start_incl, end, end_incl}`). Unique per
(site, cpe); `fetched_at` is the last answer (None: never answered), `checked_at` the
last attempt. Asked again after a day; a failure keeps the last answer; rows for CPEs no
product has are deleted. Public data, no personal data. `kev_match.basis` says whether
the CPE (`cpe`) or only the name (`name`) made a match; `csaf_match.basis` likewise says `cpe`, `purl` or `name`, from the identifiers an advisory gives.

### catalogue_name
The vendor and product names a vulnerability catalogue uses, for suggestions when a
product is declared (`GET /api/v1/inventory/names?q=`, scope `read`; any part of the name, then the closest by trigrams, or by a short name in brackets, from an index kept in memory and built again when the names change). One row per
(source, vendor, product) with `catalogue` (`kev`, `euvd`, `csaf`), `entries` (how many
of the source's entries carry the name) and `seen_at`; each poll of a feed replaces its
rows. Public data, no personal data; only running sources are read.

### asset (ADR 0035, ADR 0053)
| Column | Type | Notes |
|---|---|---|
| id | UUID | PK |
| site_id | | FK |
| ip | text | nullable (an address can move to another device); personal data |
| mac | text | nullable, `aa:bb:cc:dd:ee:ff`; unique per site |
| hostname | text | nullable; DNS-label characters only; personal data |
| seen_via | JSON | `events`, `dhcp`, `arp` |
| criticality_override | text | nullable: `low`, `normal`, `high`, `critical`, set by a person |
| first_seen_at, last_seen_at | timestamptz | received time; `last_seen_at` is written at most every 5 minutes per address |
| declared_at | timestamptz | nullable: when a person declared the device (ADR 0053); set, the device is kept until removed |
| name | text | nullable, at most 64 characters: the name a person gave; personal data |
| exposed | bool | a person said the device is reachable from the internet (zone `exposed` without a product) |
| other_names | JSON | the other host names and addresses it answers to, as a person said (ADR 0053, amended); personal data |
| serves | JSON | the sites it serves from behind a reverse proxy, as a person said |

A device on one of the site's `internal_networks`. Zone, precision and
criticality are computed when read (`teufelsberg.assets`). A discovered device
(`declared_at` null) is deleted when not seen within `retention.events_days`; a
declared one stays until a person removes it; each purge is an `assets.purged` audit
entry with the count. Readable at `GET /api/v1/assets` and
`GET /api/v1/assets/{id}` (scope `read`); the override is
`PUT /api/v1/assets/{id}/criticality` (scope `admin`, audited with the asset id
only).

No CPE column in v0.1: the KEV catalogue identifies products by vendor and
product names, so CPE would be stored but unused. CPE-based matching (via NVD
enrichment) is a v0.2 candidate and an additive column.

`kev_evaluated_at` (timestamptz, nullable) marks the item's first KEV
evaluation: until then its matches are the baseline (one `kev.baseline`
event); afterwards each new match is a `kev.match` event, even if the first
evaluation found none.

### name_pair_refused (ADR 0053, amended)
`site_id`, `name`, `other` (a device's id, or a public address of the site), `created_at`: a person said the two are not one machine, so it is not proposed again. Configuration, kept like a declared device; personal data.

### kev_match
Tracks which KEV entries already matched, so only *new* matches raise events.

| Column | Type | Notes |
|---|---|---|
| id | UUID | PK |
| site_id | | FK |
| inventory_item_id | | FK |
| cve_id | text | from KEV |
| first_seen_at | timestamptz | |
| baseline | bool | true if found during the first sync (folded into one summary event) |
| version_certain | bool | false when the version range is ambiguous |

Unique (inventory_item_id, cve_id). Matching: case-insensitive exact match on
(vendor, product) or any alias; with a declared version, a KEV entry matches
when the affected range is unspecific or includes it. On ambiguity: match,
`version_certain = false`, lower severity. KEV rules carry a low default
weight because name matching is imprecise.


### csaf_advisory, csaf_cursor, csaf_match (CSAF feed)
- `csaf_advisory`: one row per advisory and feed source (unique `source_id`, `tracking_id`): provider, revision, title, link, highest CVSS, CVEs, and the affected products in compact form (`[{vendor, product, version, range}]`, names normalised), `ot`, release and fetch times. Kept so an inventory change is evaluated without refetching.
- `csaf_cursor`: per source and provider, the last change time read from its `changes.csv` or ROLIE feed (unique `source_id`, `provider`).
- `csaf_match`: like `kev_match`, keyed by (inventory_item_id, tracking_id), with the advisory revision last reported, `baseline` and `version_certain`.
- `inventory_item.csaf_evaluated_at`: the CSAF baseline marker, as `kev_evaluated_at`.

### csaf_provider_key (CSAF feed, ADR 0036)
The OpenPGP key a CSAF provider signs with, pinned on first use: (source_id,
provider, fingerprint) unique, `first_seen_at`, `status` (`pinned`, or
`proposed`: a valid signature by another key, waiting for a person to accept
it from the source page). Keys listed in the provider's
`fingerprints` option are not stored: the configuration decides.
`csaf_advisory.signature_verified` says whether the stored revision had a valid
signature by the pinned key.

### scoped_exception (ADR 0038)
Expected activity: one actor's events of exact types on one source, optionally one target.
Configuration, not evidence: the row (and the address in clear) exists while the
exception lives and is deleted when it is removed or expires, even if events are
kept longer or shorter. The audit chain holds the actor and the reason as vault tokens.

| Column | Type | Notes |
|---|---|---|
| id | UUID | PK |
| site_id, source_id | | FK |
| actor | text | one address; a network only for sources that are not decoys |
| types | JSON | exact event types, 1 to 20 |
| target | text | nullable: any target |
| reason | text | free text a person wrote |
| created_by, created_at, renewed_at | | a user ID, never a login |
| expires_at | timestamptz | at most 180 days after creation or renewal |
| match_count, last_matched_at | | updated by the engine service when an event matches |

### euvd_match (EUVD feed)
Like `kev_match`, keyed by (inventory_item_id, euvd_id), with `cve_id`,
`first_seen_at`, `baseline`, `version_certain` and `in_kev` (already a KEV
match of the item when found: recorded, no event).
`inventory_item.euvd_evaluated_at` is the EUVD baseline marker, as
`kev_evaluated_at`. Deleted with the item.

### epss_score (EPSS feed)
The last EPSS score of each CVE that matters to an inventory item (unique `inventory_item_id`, `cve_id`): `epss`, `percentile`, `above` (over the feed's threshold), `score_date`, `updated_at`. Only CVEs watched through KEV or CSAF matches are stored.

### advisory_seen (advisories feed)
The RSS/Atom entries already evaluated, so each raises its events once: `source_id`, `entry_hash` (SHA-256 of the feed name and the entry's id; unique per source), `seen_at`. Rows older than `since_days` + 30 days are pruned at each run. No text of the entry is stored.
### signal
A rule's contribution to the level (ADR 0005).

| Column | Type | Notes |
|---|---|---|
| id | UUID | PK |
| site_id | | FK |
| rule_id | text | ID from rules YAML (e.g. `crowdsec.burst`) |
| event_ids | JSON | contributing event UUIDs |
| score | numeric | contribution after weight, before decay |
| created_at | timestamptz | = max `received_at` of contributing events (engine time base) |
| decay_half_life_s | int | copied from the rule for auditability |
| expires_at | timestamptz | when the decayed score falls below the rule's floor |
| source_id | text | nullable; none for the virtual correlation source |
| dimension | text | `risk` or `evidence` (ADR 0022) |
| entity | text | what the signal weighs on: target, else actor, else source; a vault token when it is an actor |

Decayed score: `score * 0.5 ** ((now - created_at) / half_life)`. Today,
`rule_id` is the source class (`class:deception`), `score` is V·F·C·R in
milli-points and the signal id is the event id. Expired signals are deleted;
the level changes keep their own snapshot of the contributions.

### campaign, campaign_episode, episode_relation (ADR 0077)
Written once a minute from the events, and by a person's decisions. References only, no address or name of their own except in `reasons`; deleted with the events they refer to.
- `campaign`: `id`, `site_id`, `founder` (the first event of the episode others are compared with), `first_seen_at`, `last_seen_at`, `created_at`, `created_by` (a person; null for the rules), `merged_into`.
- `campaign_episode`: `ref` (an episode's first event, PK: an episode is in one campaign at most), `campaign_id`, `site_id`, `reasons` (`kind`, `values` or `count`), `added_at`, `added_by`.
- `episode_relation`: `ref` and `other` (unique together), `state` (`suspected`, or `apart` when a person said so), `reasons`, `created_at`, `decided_by`.

### engine_input
Exactly what the level engine consumed, in order (ADR 0022, replay). Operational
data, kept like events (`retention.events_days`).

| Column | Type | Notes |
|---|---|---|
| id | UUID | PK |
| site_id | | FK |
| seq | int | per site, unique, strictly increasing |
| at | timestamptz | engine time: `received_at` for events, never earlier than the previous input |
| kind | text | `source`, `event`, `escalation`, `freshness`, `tick`, `ack`, `incident`, `saturation`, `dismiss`, `exception`, `exception_removed`, `exception_expired`, `correlation_refresh` |
| payload | JSON | the input as the engine saw it (events: only the fields the model reads) |
| config_version | text | engine configuration hash |

Inputs and their consequences (signals, level and confidence changes,
`site_state`) commit in one transaction, so they never disagree.

### notification_outbox
A notification waiting for delivery (ADR 0028). Rows are added in the
transaction that records the level or confidence change, so a receiver outage or
a crash loses nothing. Operational data, not evidence: rows are updated while
delivery is retried and purged 7 days after delivery or abandonment.

| Column | Type | Notes |
|---|---|---|
| id | UUID | PK; also the delivery id sent to the receiver |
| site_id | | FK |
| channel | text | the channel name in `notifications` |
| kind | text | `level`, `confidence` |
| created_at | timestamptz | the change's engine time |
| status | text | `pending`, `delivered`, `failed` (abandoned after 24 h) |
| attempts, next_attempt_at | | retries at 30 s, 1 min, 2 min, … up to 1 h |
| delivered_at | timestamptz | |
| last_error, last_error_at | | a snake_case code (`http_503`, `timeout`, `smtp_auth`), never the receiver's text |
| payload | JSON | the event (`teufelsberg.notification/1`); addresses and usernames only for channels with `include_personal_data` |

### engine_snapshot
One row per site: the engine state after `input_seq`, written every
`engine.snapshot_every_s`. A restart restores it and re-applies the inputs
recorded after it: no blind window, nothing computed twice.

### level_shadow, level_comparison (ADR 0076)
The new level count beside the one that decides. Operational data; nothing that decides reads them.
- `level_shadow`: one row per site. `version` (the count and the engine configuration), `since` (compared from), `input_seq` and `at` (how far it has read `engine_input`), `current` and `proposed` (the two levels there), `says` (what the present count said last), `state` (the new count's engine state).
- `level_comparison`: a period in which the two levels differed. `started_at`, `ended_at` (null while it lasts), `current`, `proposed`, `reason` (counts, names of tools, trigger ids; no address). Deleted with the events of its time.

### level_change
| Column | Type | Notes |
|---|---|---|
| id | UUID | PK |
| site_id | | FK |
| from_level | int 1–5 | nullable for the first computation |
| to_level | int 1–5 | |
| at | timestamptz | engine time |
| contributions | JSON | the explanation's contributions — `signal`, `source`, `class`, `dimension`, `entity` (a vault token when it is an address), `entity_role`, `decayed`, `weight`, `cause` — a self-contained snapshot, valid after signals are deleted; the triggers in force, with the event each rests on (`ref`), are in `reason_params.explanation.triggers` |
| reason_template | text | template ID from the rules YAML |
| reason_params | JSON | structured parameters (counts, rule names); personal data only as vault tokens (`pd:<token>`) |
| config_version | text | hash of the rules + site config used for this computation |
| prev_hash, row_hash | text | hash chain (ADR 0012) |

The human-readable reason is **rendered at read time** from template and
parameters, resolving vault tokens to clear values while they exist and to
the token once erased. Rows are never rewritten (ADR 0012), and explanations
stay deterministic (ADR 0005). `config_version` makes it explicit which rules
and network definitions produced a change, so replay with a newer config is
a different, labelled computation rather than a silent divergence.

`reason_params.explanation` holds the rest of the ADR 0022
explanation: Risk and Evidence scores, matrix cell, corroborating sources,
triggers, neutral values used and the calibrating flag. Contribution entities
that are actors are vault tokens; `GET /api/v1/level/history` resolves them
while the vault still holds the value.

### confidence_change
"Silence is not safety": the engine's confidence state is a first-class,
audited record next to the level.

| Column | Type | Notes |
|---|---|---|
| id | UUID | PK |
| site_id | | FK |
| from_state | text enum | ok / degraded / unknown; nullable at first |
| to_state | text enum | ok / degraded / unknown |
| at | timestamptz | |
| stale_source_ids | JSON | sources stale at that moment |
| reason_template / reason_params / config_version | | as for level_change |
| prev_hash, row_hash | text | hash chain (ADR 0012) |

`degraded`: at least one enabled source stale. `unknown`: no fresh source, or
the engine tick itself is late beyond a threshold. The current level and
confidence are also kept in a small `site_state` row (site_id, level,
calibrating, acknowledgement_pending,
confidence, updated_at) for cheap reads by the UI, the API and the metrics endpoint.

### audit_entry
| Column | Type | Notes |
|---|---|---|
| id | UUID | PK |
| seq | int | autoincrement, preserves insert order cheaply on SQLite and Postgres |
| site_id | | FK, nullable for global events (e.g. login) |
| at | timestamptz | |
| actor_type | text enum | system / rule / user |
| actor_id | text | rule ID, user login or "system" |
| action | text | controlled vocabulary, e.g. `ingest.rejected`, `ingest.rollup`, `source.added`, `source.updated`, `source.disabled`, `source.reenabled`, `source.retired`, `source.restored`, `source.status_changed`, `inventory.added`, `inventory.updated`, `inventory.removed`, `incident.declared`, `level.acknowledged`, `auth.login`, `auth.login_failed`, `setting.changed`, `event.dismissed`, `exception.added`, `exception.renewed`, `exception.removed`, `exception.expired`, `user.created`, `user.erased`, `export.created`, `backup.created`, `backup.restored`, `vault.key_adopted`, `retention.run`, `retention.purged`, `chain.truncated`, `vault.key_rotated` |
| subject | text | resource reference, e.g. `event:<uuid>` |
| details | JSON | capped at 8 KiB (same validation as `event.attributes`); personal data only as vault tokens |
| prev_hash | text | `row_hash` of the previous entry in the chain |
| row_hash | text | SHA-256 over the canonical JSON of this row + `prev_hash` |

No update or delete path exists for this table, in the ORM or in jobs.

### Hash chain (ADR 0012)
`audit_entry`, `level_change` and `confidence_change` share **one chain per
site**, ordered by a `seq` column drawn from a shared per-site sequence (all
three tables carry `seq`; global entries such as logins use a separate
global chain). Each row's `row_hash` covers its canonical content
and the previous row's hash, so any modification or deletion breaks every
later hash. `teufelsberg verify` recomputes the chain and reports the first
broken link. The current head hash is shown in the UI, exported with every
backup and logged daily (`chain_heads`, after the retention run), so it can be anchored outside the system (e.g.
copied to the user's ticketing or document system). Retention deletes
evidence only as whole chain prefixes older than `evidence_days`, after
writing a `chain.truncated` entry that records the last deleted hash; the
chain therefore remains verifiable from that point on.

### setting
Runtime settings (ADR 0031). Only the keys listed in `settings_store.KEYS`
and `sites.<site>.domains` for each configured site exist; secrets and
bootstrap settings never do.

| Column | Type | Notes |
|---|---|---|
| key | text | PK, e.g. `retention.events_days`, `sites.default.domains` |
| value | JSON | validated against the key's bounds and the configuration model |
| revision | int | incremented on each change; a site's domains are changed only with the revision last read (409 otherwise) |
| updated_at | timestamptz | |
| updated_by | text | user ID (never a login) |

A key also set in the YAML or the environment is ignored here: the
configuration wins and the UI shows the key as locked. Each change is a
`setting.changed` audit entry with the old and new value.

### personal_data (vault)
The only place that holds the personal data used by evidence records, sealed with
AES-GCM under a key derived from the vault key (ADR 0068).

| Column | Type | Notes |
|---|---|---|
| token | text | PK, random (not derived from the value) |
| site_id | | FK |
| kind | text enum | ip / username / hostname / note (free text a person wrote, e.g. a dismissal reason) |
| value | text | sealed (base64 of nonce and ciphertext, bound to token and kind); nullable — set to NULL when erased |
| sealed | bool | the value is sealed; values written in clear before ADR 0068 are sealed at the next start |
| lookup_hash | text | `HMAC(site key, kind ‖ value)`, indexed, NULL when erased |
| first_seen_at, last_seen_at | timestamptz | |
| erased_at | timestamptz | nullable |

Writers call `vault.tokenize(kind, value)`: if a live entry with the same
`lookup_hash` exists, its token is reused (stable pseudonyms while the value
is retained, so patterns stay analysable), otherwise a new token is created.
After `retention.pseudonymize_after_days` since `last_seen_at`, a nightly job
sets `value` and `lookup_hash` to NULL. Evidence rows keep pointing to the
token, which is now anonymous; nothing in the evidence chain changes.

**Key rotation:** the HMAC key only protects the lookup index against
brute-force of low-entropy values (IPv4). Rotation recomputes `lookup_hash`
for live entries with the new key and then discards the old key; erased
entries have nothing to recompute. Tokens never change, so rotation breaks no
pattern. Anonymization comes from erasing values, not from destroying keys.
Default rotation: yearly, plus on demand.

`teufelsberg vault rotate-key [--new-key-file F]` does it, only while no
server runs on the database (it takes the instance lock). It re-indexes the
live values, records the new key's check value in `vault_meta` and a
`vault.key_rotated` audit entry (the count, never key material). A key from
the configuration needs `--new-key-file` and must then be put in the secret
store; a key generated in `<data_dir>/secrets/` is replaced in place.

**Wrong key:** `vault_meta` holds a check value derived from the key (an HMAC
of a constant, not the key). The server and the CLI refuse to start with a key
that does not match it: with the wrong key, lookups would silently stop
matching and the same address would get a second pseudonym. A database
restored from a backup needs the key that was current when the backup was
taken.

Event attributes pseudonymized with the vault key (`<name>_pseudonym`) are
operational data: after a rotation the same username gets a new pseudonym,
and the old one leaves with the event retention.

### user, session, api_token (ADR 0011)
| Table | Columns | Notes |
|---|---|---|
| user | id, login, password_hash (argon2id), role, external_id, created_at, last_login_at, disabled, erased_at | `role` is `admin` only in v0.1; `external_id` reserved for OIDC. Evidence names users by ID only. `teufelsberg user erase` (a person left) replaces the login, revokes tokens, deletes sessions and erases the vault values of that login; the row and its ID stay, `erased_at` is set, audited as `user.erased`. The last active admin cannot be erased |
| session | id, user_id, created_at, last_seen_at, expires_at, csrf_secret | server-side; cookie holds a signed session id only; idle and absolute expiry |
| api_token | id, name, token_hash (sha256), user_id, scopes, created_at, last_used_at, revoked_at | high-entropy tokens shown once at creation; `scopes` per ADR 0015 (`read`, `admin`) |
| ingest_token | id, site_id, source_id, name, token_hash (sha256, unique), created_at, created_by, expires_at, last_used_at, revoked_at, replaced_by | ADR 0020: `tbi_` tokens a push source presents; generated by Teufelsberg, shown once, looked up on each request (revocation is immediate, also across processes); `last_used_at` updated at most once a minute; audited as `ingest_token.created` / `.revoked` / `.rotated`, never with the value or hash. Rotation sets `replaced_by` and lets the old token run out through `expires_at` (grace period, default 24 h; an earlier expiry is kept); a token already replaced is not picked again by default |

Login attempts are rate-limited per account and per client IP and audited.

## Raw payloads (open question 2)

**Decision: store raw payloads, size-limited, short retention, configurable per source.**

- Ingest writes the raw body under `storage.raw_dir` (default
  `/var/lib/teufelsberg/raw`), one file per event:
  `<received_date>/<event_id>.json`. `event.raw_ref` holds the relative path.
- **Oversize payloads (> 256 KiB) are never truncated into invalid JSON.**
  The file instead holds a wrapper: `{"truncated": true, "size": n,
  "sha256": "...", "prefix": "<first 16 KiB as text>"}`. The event is still
  ingested from the parsed body if the parser could read it within the
  request limit, otherwise rejected and audited.
- `store_raw` per source; default **true** for the official collectors,
  **false** for the generic webhook.
- Retention: `retention.raw_days` (default **3**), deleted nightly; the same
  job nulls `raw_ref`.

Raw payloads support collector debugging and rule tuning during shadow mode;
they are personal-data-heavy, hence the short default.

## Ingestion pipeline (single point of accounting)

Every incoming occurrence passes these steps in this order, so each
occurrence is counted exactly once and replay is deterministic given the
arrival order (`received_at`, then a per-instance sequence number):

1. **Authenticate and size-check** (hard limits: reject + audit).
2. **Rate state:** the source's token bucket decides `normal` or `over_soft_limit`.
3. **Parse and normalize** to the Event schema; compute `actor_internal`, `dedup_key`, `config_version`.
4. If `normal` → **dedup** (sliding window) → insert or increment `count`.
5. If `over_soft_limit` → **aggregation only**, dedup bypassed: fold into the
   current `aggregated = true` row for (source, category, type, minute).
   Aggregated rows are never dedup targets.

The engine treats `count` uniformly, whatever produced it.

## Ingestion limits

Per push source, two thresholds (configurable):

- **Soft limit** (default 600 **events**/min, sliding window): beyond it, new events are
  folded into one `aggregated = true` event per (source, category, type) per
  minute, with `count` and a bounded sample of distinct actors in
  `attributes`. Nothing is silently lost; an attack burst stays visible as
  evidence and still drives the engine via `count`.
- **Hard limit** (default 120 **requests**/min, plus a request body cap of 1 MiB):
  requests are rejected with 429/413 and a throttled `ingest.rejected` audit
  entry is written (at most one per source and reason per minute and 30 per
  minute overall, each carrying the number suppressed). All unknown source
  names share one key and are recorded as `unknown`: a made-up name is
  attacker text and never enters the chain. A malformed payload is recorded
  by its parser error code only (`PayloadError.code`); the message, which may
  quote the input, goes to the operational log truncated and IP-redacted.
  If the database transaction fails, the raw payload file written for it is
  deleted. Accepted events are not audited one by one: the event
  table is their record; the evidence chain records rejections, source
  status changes and hourly ingest rollups (below).
- Request bodies up to the body cap are parsed; the raw-payload store keeps at
  most 256 KiB per request (larger bodies are stored as the wrapper described
  above).
- Counters are in memory (single instance): a restart can let one extra burst
  through, which dedup and aggregation still account for.

## Ingest rollups (completeness evidence)

Because accepted events are not written to the chain one by one, the chain
records a summary of every **closed hourly window** (by `received_at`, UTC) for
every site, so that deleting, forging or editing event rows is detectable:

- The pipeline keeps per-source counters for the open window in
  `ingest_window` (source_id, window_start, site_id, accepted, deduplicated,
  aggregated, rejected, filtered, not_recognised), updated **in the same transaction** as the
  event rows: they survive a restart and can never disagree with the rows.
  `filtered` counts syslog messages that were not security events (ADR 0032);
  `not_recognised` counts those the plugin does not understand. A rollup carries
  either only when it is not zero. `unread_program` (source_id, window_start,
  program, lines) says for a day which programs they came from: names and counts,
  never text, and never on the chain.
- A background job (every 60 s) closes each window 120 s after it ends and
  appends one `ingest.rollup` entry on the site's chain, with `window_start`,
  `window_end`, per-source counters, `rows` (rows created in the window) and
  `rows_digest` (SHA-256 over the sorted `id|source_id|received_at|category|type`
  of those rows — immutable fields only, no personal data). The entry, the
  deletion of the window's counters and the advance of `rollup_state` commit
  together.
- Windows with no traffic get an entry too: **silence is recorded**, never
  inferred. Volume is constant (24 entries per site per day), whatever the
  event rate. After an outage, missed windows are closed in catch-up batches.
- `teufelsberg verify` and `GET /api/v1/evidence/verify` check, per site: the
  rollups are contiguous; for windows still within `events_days`, the row count
  and digest match; and the sum of `event.count` equals the occurrences in the
  rollups plus the open windows, minus what retention purged (this catches
  edited counts). The retention run records each purge as `retention.purged`
  (occurrences removed, and the cut-off: windows before it are not checked
  again), and a `chain.truncated` entry carries the rollup and purge totals of
  the prefix it deleted, so the check keeps holding after both kinds of
  retention. The events seetact makes about itself (ADR 0065) never come in
  from a source, so no counter holds them: they are left out of this sum and
  shown apart (`own_events`; `own_occurrences` in a purge). The row count and
  digest cover them like any other.

What this does not prove: that a source sent everything it saw (that is the
freshness monitor's job, and a limit of push sources), or that rows were not
altered before their window closed.

## Personal data and retention (open question 4)

IP addresses, usernames and hostnames of people's devices are personal data
under GDPR; storage limitation applies even to evidence. The evidence trail
must survive and stay tamper-evident; identifiable data must not live forever.
The two goals are reconciled by separation (ADR 0012):

- **Operational data** (`event`, `signal`, raw payloads) holds personal data
  in clear because the engine and, later, actions need real values. It is
  short-lived and **deleted**, never rewritten.
- **Evidence** (`audit_entry`, `level_change`, `confidence_change`) holds
  personal data **only as vault tokens** from the moment it is written, and is
  immutable and hash-chained.
- **The vault** maps tokens to values, sealed under a key derived from the vault
  key and bound to their token (ADR 0068); erasing a value there anonymizes every
  evidence row that references it without touching the chain.

| Data | Default | Config key |
|---|---|---|
| Events | 30 days | `retention.events_days` |
| Raw payloads | 3 days | `retention.raw_days` |
| Signals | expired + 7 days | `retention.signals_days` |
| kev_match | while the inventory item exists | — |
| csaf_match | while the inventory item exists | — |
| csaf_advisory, csaf_cursor | while the source exists | — |
| epss_score | while the inventory item exists | — |
| advisory_seen | `since_days` + 30 days | — |
| Engine input log | 30 days | `retention.events_days` |
| Vault values | erased 90 days after last seen | `retention.pseudonymize_after_days` |
| Evidence (audit, level and confidence changes) | 2 years, deleted only as whole chain prefixes | `retention.evidence_days` |
| System log (seetact's own warnings and errors, ADR 0067) | 30 days | `retention.system_log_days` |
| Sessions | until expiry + 1 day | — |

### The nightly run
The server runs retention once a day (first check an hour after start);
`teufelsberg retention plan` counts what a run would remove now and
`teufelsberg retention run` runs it (with the server stopped). One run:

1. **Events**, per site: rows whose last occurrence is before the cut-off,
   rounded down to a whole rollup window and limited to windows already
   rolled up, with their raw bodies. A `retention.purged` entry on the site's
   chain records the count, the occurrences and the cut-off.
2. **Engine input log**: inputs before the cut-off that the engine snapshot
   already covers (the engine restarts from the snapshot, so later inputs stay).
   Replay of a site then starts from a *partial* log (docs/engine.md).
3. **Signals** expired more than `signals_days` ago; **raw bodies** older than
   `raw_days` (and day folders no row points to any more).
4. **Vault**: values not seen for `pseudonymize_after_days` are erased; tokens
   stay, so the evidence does not change. **System log** records (ADR 0067)
   whose last occurrence is older than `system_log_days` are deleted.
5. **Evidence**, per chain: the longest prefix older than `evidence_days`,
   always keeping the newest entry. A `chain.truncated` entry is appended first
   (last deleted `seq` and hash, and the carried ingest totals); verification
   starts from it and fails if any entry before it is still there, so a mark
   cannot hide entries from the check.
6. A `retention.run` entry on the global chain with the windows used and the
   counts.

The 2-year evidence default is a starting point to be validated against the
user's own obligations (NIS2 supervision, contracts). **The periods are
runtime settings** (ADR 0031): a key set in the YAML or the environment wins
and is locked in the UI; otherwise the value from *Settings → Retention and
privacy* (`setting` table) applies, else the default. Validation is the same
in both places (`pseudonymize_after_days ≤ evidence_days`, per-key bounds),
every change is audited as `setting.changed`, and shortening a window first
shows what the next run will delete. Retention and erasure runs are themselves
audited (counts only, no personal data).

## Backup and recovery

Evidence is only as good as its survival. v0.1 ships:

- `teufelsberg backup create <dir>`: consistent online snapshot of the SQLite
  database using SQLite's backup API (safe with WAL), the raw-payload
  directory and a manifest with the chain head hashes, the vault key's check
  value and file digests; for PostgreSQL it wraps `pg_dump`.
- `teufelsberg backup verify <dir>` checks the files and, for SQLite, the hash
  chains before restore; `backup restore <dir>` restores only a verified
  backup, with the server stopped, never over existing evidence without
  `--force`. Both are audited. See `docs/backup.md`.
- Documentation of a backup schedule and of optional continuous replication
  (e.g. Litestream, Apache-2.0, as an external tool the user runs — not a
  dependency).
- Vault key material is backed up separately from the database. Restoring a
  database without its key still yields valid, verifiable evidence; the key
  protects only the lookup index, so `teufelsberg vault adopt-key` rebuilds it
  with the key in use and tokens keep resolving.

## Entities designed now, implemented later

- **incident**: `id, site_id, title, status, became_aware_at, significance,
  assessment_details`. Art. 23 clocks (24 h / 72 h / 1 month) are **computed**
  from `became_aware_at` and stored as reminder rows, so per-country criteria
  can change without schema churn (ADR 0008). Link table `incident_event`
  added later; Event needs no forward FK now. Incidents are evidence:
  immutable timeline entries in the hash chain, personal data as vault
  tokens, their own retention rule.
- **action**: `id, site_id, action_id, params, risk, reversibility, status,
  proposed_by (actor_type/actor_id), approved_by (user id, ADR 0011), ttl`.
  Lifecycle transitions are audit entries.
- **ai_role_assignment**: `role, connection_id, model` (ADR 0009). No FK from
  v0.1 tables.

All three reuse the `actor_type/actor_id` convention of `audit_entry` and the
`site.protected_ranges` defined now.

## Indicator lists (ADR 0040)
`ioc_indicator`: one row per address or network an indicator source (`ioc-feed`, `taxii-feed`, `misp-feed`) lists now: `site_id`, `source_id`, `value` (canonical network), `added_at`, `c2` (the source names it a command-and-control server, per indicator; ADR 0052), `context` (JSON, nullable: what the source says about it, bounded: `confidence` 0–100, up to 8 `labels`, up to 5 `names`, a `title` of at most 120 characters, `first_seen` as a date); unique (`source_id`, `value`). Replaced by each successful fetch, deleted when the source is retired. Third-party data, never exported. The lists are also held in memory for matching at ingest.
