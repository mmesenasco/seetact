# Correlation rules

The correlation engine finds patterns that no single source reports. Examples are a sign-in that succeeds after a run of failures, or an endpoint detection followed by a connection to a known command-and-control server. Each pattern found becomes a signal in the alert level, from the virtual `correlation` source (see `docs/engine.md`). The design is ADR 0019.

## Rules are written on meaning, never on products
Rules use only the **normalized fields** of the field catalogue (`src/teufelsberg/engine/fields/v1.yaml`):

| Kind | Fields |
|---|---|
| Event fields | `category`, `type`, `severity`, `actor`, `actor_internal`, `target` |
| The site's side | `asset`, `zone`, `site` |
| The other side | `peer`: the external address involved, the actor when it is outside, else the address the actor reached (ADR 0040) |
| Where the event came from | `source`, `source_class` |
| Normalized attributes | `attributes.outcome`, `attributes.risk`, `attributes.change`, `attributes.sensor_state`, `attributes.user`, `attributes.decoy_credential`, `attributes.c2_connection`, `attributes.ioc_match`, `attributes.ioc_on`, `attributes.exposed`, `attributes.attack_tactic`, `attributes.cve`, `attributes.known_exploited` (set by the core: the CVE is a known-exploited vulnerability of the target's inventory item; ADR 0019), `attributes.blocked` (set by the core from what the source said: `true` when it stopped it, `false` when it says it let it through, absent when it did not say; never "blocked" by default), `attributes.transfer_tool` (a data-transfer tool seen in data theft was started), `attributes.actor_request` (an intrusion detection alert on a request the actor sent, on a connection it opened) |

**`attributes.user`** is the account an event is about, and is derived by the core, never taken from a plugin: an account's SID pseudonym (`account_sid`, the same in every Windows event, where the name is not), else the account's vault token (`account_ref`, ADR 0034), else an attempted name's pseudonym (`username`). A clear name never reaches the engine. Accounts named differently by two sources (a token in one, a pseudonym in the other) are two users to the rules.

**`asset`** is the site's own side of an event: the actor when it is inside the site's networks, otherwise the target. Group rules about one machine by `asset`: a PC is the target of an endpoint detection and the actor of the connection it then makes, and both land in the same group. The sources must name the machine the same way (its address); a host name in one and an address in the other do not meet yet. **`zone`** says where the asset is: `ot` when its address is in the site's `ot_networks`, `internal` when it is in `internal_networks`, otherwise `unknown` (a service name, for instance). It is fixed when the event is received and kept in the engine input, so a replay reads the zone the event had even after the networks change; `unknown` never matches `ot` or `internal`. Both are personal data like `actor` where they hold an address. In rule examples `asset` is derived from `actor`, `actor_internal` and `target` as the pipeline does; set `zone` in the example when the rule reads it.

**`site`** has the same value for every event of a site. Group by it when the steps of a pattern happen on different machines: an intrusion detected on a PC, then backups deleted on the backup server. Each site has its own correlator, so grouping by `site` never mixes two sites. Rule examples set it as the pipeline does.

A rule therefore works with every source of the right kind. "Failed then successful sign-in" covers a VPN, Microsoft 365 or a firewall portal alike, as long as the plugin sets `category: authentication` and `attributes.outcome`. **Plugin authors:** set these attributes whenever your source carries the meaning. Two events that differ in one of them are never merged by ingest dedup.

Every rule declares `schema_version`, the catalogue version it is written for. A field name the catalogue does not have is an error, so a typo never produces a rule that silently never fires. The OCSF step of ADR 0026 will be catalogue version 2, with a declared migration.

## Format
The format is a restricted subset of the Sigma correlation specification. Base detections and the correlation live in one file:

```yaml
schema_version: 1
id: corr.access_after_probing          # always corr.<name>
title: Successful sign-in after probing from the same actor
severity: 85                           # V of the signal a hit produces (0-100)
attack_tactic: credential-access       # optional; a late tactic at level 4 means level 5
detections:
  probe:
    scan: {category: network, source_class: [ids, firewall, edge-detection, deception]}
    condition: scan                    # and, or, not and parentheses over selections
  success:
    selection: {category: authentication, attributes.outcome: success}
    condition: selection
correlation:
  type: temporal_ordered
  rules: [probe, success]
  group-by: [actor]
  timespan: 1h
tests:
  - name: firewall scan, then VPN login
    expect: fire
    events:
      - {after: 0s, category: network, source_class: firewall, actor: 198.51.100.21}
      - {after: 30m, category: authentication, attributes.outcome: success, actor: 198.51.100.21}
  - name: a mistyped password, then success
    expect: no_fire
    events:
      - {after: 0s, category: authentication, attributes.outcome: failure, actor: 198.51.100.20}
      - {after: 1m, category: authentication, attributes.outcome: success, actor: 198.51.100.20}
```

### Detections
A selection is a map from field to value, and all of its fields must match.
- **Values:**
  - a list means "any of";
  - text is compared case-insensitively;
  - `true`, `false` and numbers are compared exactly.
- **Modifiers:** `field|contains`, `|startswith`, `|endswith`, `|cidr` (an address in a network), and `|gt`, `|gte`, `|lt`, `|lte` for numbers. One modifier per field.
- **Condition:** combines selections with `and`, `or`, `not` and parentheses.
- **Not supported**, and refused when the rule is loaded: regular expressions (ReDoS risk), other modifiers, and fields outside the catalogue.

### Correlation types
| Type | Fires when, for one group |
|---|---|
| `event_count` | at least `condition.gte` matching events within `timespan` |
| `value_count` | at least `condition.gte` distinct values of `condition.field` within `timespan` |
| `temporal` | all the listed detections have matched within `timespan`, in any order |
| `temporal_ordered` | the listed detections have matched in that order within `timespan` |

- **Groups:** events are grouped by the `group-by` fields (1 to 4). An event without a value for them does not take part.
- **One attack, one hit:** after a hit, its group stays open for the rule's `timespan`. Completing the pattern again within it **refreshes** the hit: the same signal restarts its decay and its triggers are held longer, instead of a new signal (ADR 0019, amended). Count rules count again from zero after each hit or refresh; sequence rules keep their earlier steps, so the same probing followed by another success is seen. A completion after the window has passed is a new hit.
- **An event counts once:** an event delivered again (same id) changes nothing.
- **Members:** a hit records the ids of the events that formed it, so each event can show the patterns it was part of (`docs/events.md`). The level engine does not use them.
- **Time:** windows use the time seetact received the events, never the time the source claims.

### Rules built on other rules (chains)
A rule's `correlation.rules` may name another rule by id next to its own detections, as the Sigma correlation specification allows:

```yaml
detections:
  success:
    selection: {category: authentication, attributes.outcome: success}
    condition: selection
correlation:
  type: temporal_ordered
  rules: [corr.authentication_failure_burst, success]   # the burst's hits, then a success
  group-by: [actor]
  timespan: 1h
```

The named rule's **hits** match that step, carrying the hit's group values; its own detections never see them, and an ordinary event never matches a named rule. The guards (ADR 0019 amendment) are checked when the rules load, and each failure stops the service with one line:
- **One level deep:** a chain names base rules only, never another chain.
- **No cycles:** a rule never names itself, directly or not.
- **Group fields on both sides:** a chain groups only by fields the named rule groups by, because the hit carries only those values.
- **Hits only:** refreshes of the named rule never reach the chain, so a long attack counts once and cannot amplify the rule above it.

A chain's examples run with the rules it names. On the rules page a chain waits while the rule it names waits.

### Examples are mandatory
Each rule ships with `tests`: events (with `after:` offsets) that must fire it, and events that must not. `repeat: N` with `every: 10s` stands for N such events, `every` apart, starting at `after`.
- **Shipped rules:** CI runs their examples.
- **Your own rules:** `seetact rules test DIR` runs them. A directory set as `engine.correlation_rules` is checked at startup, and a rule whose examples fail stops the service with one line naming it.

```bash
seetact rules list            # the shipped library
seetact rules test            # run every example
seetact rules test /config/rules
```

## Bounded state
Each rule keeps at most `max_groups` groups (default 10 000). A group keeps only the entries that can still complete its pattern: a newer entry that can do everything an older one could replaces it (the latest entry per counted value, the latest per step, and in an ordered sequence an older step is dropped when a newer one of the same step has nothing of the next step between them). A group therefore holds at most `gte` entries for counts and a handful for sequences, however long a flood from one actor lasts. `max_events_per_group` (default 1 000) stays as a hard bound. Past either bound, the oldest are evicted and the site's confidence turns **degraded** for an hour (`confidence.correlation_saturated`, naming the rule), because the rule may have missed something. Nothing is dropped silently. A hit lists, and an open hit remembers, at most 20 event ids, as many as the largest count threshold in the shipped library.

### Memory budget
The worst case of one site's correlator, every rule filled to its bounds, must fit `engine.correlation_memory_budget_mib` (default 1024 MiB per site). The service measures it at startup on the machine it runs on and does not start above the budget, with one line naming the largest rules: lower their `max_groups` or raise the budget. Each site has its own correlator, so an instance needs this for every site. The shipped library needs about 670 MiB per site at worst. Rules grouped by site declare `max_groups: 10` (one correlator per site holds one such group), and the rules grouped by virtualization host `max_groups: 1000`.

```bash
seetact rules bench --worst-case            # per rule: groups, bytes per group, worst MiB
seetact rules bench --worst-case --sites 4  # the total for four sites
```

Occurrences folded by ingest deduplication count as separate matches. An event with `count` 25 is 25 failed sign-ins, so the burst rule sees all of them. The level still counts the event once.

State is part of the engine snapshot, and matches recorded after it are re-applied on restart, so a pattern that spans a restart is still found.

## The shipped library
Written by class, tested with synthetic sources of every kind:

| Rule | Pattern |
|---|---|
| `corr.deception_and_internal_evidence` | an actor touches a deception asset and is seen by an IDS, endpoint or identity source within 24 h; a firewall or edge source counts only for an actor inside the network |
| `corr.access_after_probing` | network probing reported by a sensor (Cloudflare included), then a successful sign-in from the same actor within 1 h. Failed sign-ins alone are not probing: a burst of them then a success is `corr.burst_then_success` |
| `corr.authentication_failure_burst` | 20 failed sign-ins from one actor within 10 min |
| `corr.burst_then_success` | a hit of `corr.authentication_failure_burst`, then a successful sign-in from the same actor within 1 h (a chain) |
| `corr.distributed_failures_on_target` | failed sign-ins from 10 or more distinct outside addresses against the same service within 10 min (password spraying spread over many addresses); internal addresses do not count |
| `corr.exploit_on_known_vulnerable_asset` | an exploit attempt (IDS, firewall, endpoint) whose CVE is a known-exploited vulnerability of the inventory item its target runs (KEV or EUVD), blocked or not |
| `corr.firewall_changed_from_outside` | a firewall configuration change (`attributes.change: policy_changed`) from an outside address; a provider's address goes in a scoped exception |
| `corr.admin_failures_then_change` | failed sign-ins to a firewall from an outside address, then a configuration change from the same address within 1 h |
| `corr.actor_many_assets` | one actor against 5 distinct assets within 1 h, through network events or failed sign-ins (successful sign-ins do not count) |
| `corr.ioc_seen_internally` | an internal host reached an address one of your indicator feeds lists, matched on arrival or found by the feed in the last 7 days (ADR 0040); inbound activity from a listed address is marked, not a hit |
| `corr.admin_granted_then_signin` | an account added to an administrators group, then a successful sign-in by the same account within 24 h |
| `corr.new_account_then_remote_signin` | an account created, then a successful sign-in from an address outside the site's networks within 24 h |
| `corr.remote_access_after_outside_signin` | a sign-in from outside the site's networks, then a remote-access tool (LOLRMM catalogue) installed as a service on the same machine within 24 h |
| `corr.mfa_denials_burst` | three multi-factor prompts denied or unanswered for one account within 1 h |
| `corr.mfa_fatigue_then_success` | a hit of `corr.mfa_denials_burst`, then a successful sign-in for the same account within 1 h (a chain) |
| `corr.mail_rule_forward_and_hide` | for one account, mail forwarded out and a rule that deletes or hides messages, within 1 h in either order or in one rule |
| `corr.privilege_change_after_risky_signin` | a risky successful sign-in, then an admin role, a mail forwarding rule or MFA disabled on the same account within 24 h |
| `corr.sensor_disabled_then_activity` | a security sensor disabled or tampered with, then activity on the same asset (`asset`) within 1 h |
| `corr.detection_then_c2` | an endpoint detection and a connection to a known C2 from the same machine (`asset`) within 24 h, in either order |
| `corr.backup_tampered_after_intrusion` | an intrusion signal (severity 60 or more from an IDS, endpoint, identity, edge-detection or deception source) anywhere on the site, then backups deleted or their protections switched off within 72 h (grouped by `site`) |
| `corr.hypervisor_opened_after_intrusion` | an intrusion signal as above, then SSH or the shell enabled, lockdown disabled or a defence switched off on a virtualization host within 24 h (grouped by `site`) |
| `corr.many_vms_powered_off` | five or more virtual machines powered off on one host (`asset`) within 10 min, however they were stopped (`attributes.change: vm_powered_off`) |
| `corr.vms_powered_off_after_access` | SSH or the shell enabled, lockdown disabled or a successful SSH sign-in on a virtualization host, then a hit of `corr.many_vms_powered_off` on the same host within 24 h (a chain) |
| `corr.transfer_tool_after_intrusion` | an intrusion signal as above, then a data-transfer tool seen in data theft (rclone, MEGA clients, WinSCP, restic and others; `attributes.transfer_tool`) started anywhere on the site within 72 h (grouped by `site`) |
| `corr.tactic_progression_on_asset` | events of severity 47 or more about one machine (`asset`) naming three or more distinct ATT&CK tactics within 24 h (`value_count` of `attributes.attack_tactic`); sign-ins carry no tactic |
| `corr.exploit_then_execution` | an exploit attempt from outside (an IDS or firewall alert naming a CVE or the initial-access tactic) against a machine, then an execution detection (tactic execution, severity 47 or more) from an endpoint sensor on the same machine within 1 h |
| `corr.outside_signin_then_execution` | a successful sign-in from outside the site's networks to a machine, then an execution detection on the same machine within 1 h |
| `corr.origin_reached_around_cdn` | an address the CDN (`source_class: cdn`) acted on, and the site's own firewall or IDS saw the same address reach the site directly and says it let it through (`attributes.blocked: false`), in any order within 1 h. A reverse proxy does not count: behind the CDN it names the visitor's address for traffic that did pass through the CDN. Minimum level 3 for 24 h (trigger `network.origin_reached_around_cdn`) |
| `corr.origin_maybe_reached_around_cdn` | the same when the firewall or IDS does not say whether it blocked (`attributes.blocked` absent); severity 55, no minimum level |

Events from an address in the site's `scanner_allowlist` feed no correlation, from any source: an authorised scanner sweeps by design.

### Rules that wait for a source
A rule fires only when a connected source can report what it looks for. Each plugin declares the normalized attributes it can set (`normalized_attributes`; generic syslog and the webhook can set any, through their mapping). A rule whose steps no active source of the site can meet is **waiting**: Settings → Rules (`/settings/rules`, `GET /api/v1/sites/{site}/rules`, scope `read`) lists it with the kind of source each step needs, and `seetact rules list` prints what each step asks for. A waiting rule is a blind spot, never a quiet network. The check is static: it reads the rule and the plugins' declarations, not the events received. In the same way a plugin declares the ATT&CK tactics it can name (`reported_tactics`), so the live display can tell a tactic nobody watches from a quiet one.

Each integration adds rules with its own examples as it arrives. `docs/correlation-coverage.md` maps the library to ATT&CK tactics and to the integrations that feed each rule, with the gaps that remain.

## Export to Sigma
`seetact rules export [DIR] [--out DIR]` writes each rule as Sigma, so a SIEM can run the same patterns on its own data (ADR 0013). Each rule becomes:
- one Sigma detection rule per base detection, named so the correlation can reference it;
- one Sigma correlation rule, named after the rule id without `corr.`. A chain references the rule it names by that name, so export both together.

| Exported item | Value |
|---|---|
| `logsource` | `{product: teufelsberg, category: normalized_event}` |
| Field names | the catalogue names, mapped by the SIEM like any log source |
| `id` | UUIDs derived from the rule id, stable across exports |
| `level` | from `severity`: below 20 informational, 20–39 low, 40–69 medium, 70–89 high, 90 and above critical |
| `tags` | the ATT&CK tactic as `attack.<tactic>` |

## Scenarios: the tuning bench
`src/teufelsberg/engine/scenarios/` holds synthetic multi-source scenarios. Each one describes:
- sources by class;
- background noise;
- a timeline of attack steps, freshness changes and human decisions;
- what the level should do.

`seetact scenario run [NAME] [--json]` runs them through the same pipeline as the service (level engine and correlation, no database) and reports the level timeline, the correlations that fired, and the share of time at or below level 2. `--config` and `--rules` try a different engine configuration or rule set against the same scenarios: this is how a change is tuned before it reaches shadow mode.

| Scenario | What it checks |
|---|---|
| `quiet_network` | a week of ordinary noise stays at or below level 2 for 90 % of the time (ADR 0022 calibration target; met since the amendment of the per-source cap) |
| `browsing_listed_address` | devices that reach a large provider's address a public list names leave the level at 1 |
| `vpn_bruteforce_compromise` | failed VPN logins, then a success: the failure-burst and access-after-probing correlations, level 3 |
| `business_email_compromise` | risky sign-in, then mail forwarding: correlation, level 3 |
| `ransomware_chain` | endpoint detection, then a C2 connection: level 4, then 5 from the late tactic; 5 waits for a person |
| `allowlisted_scanner` | the site's own scanner on the canary changes nothing; a real attacker gives 4 at once |
| `vulnerability_posture` | known-exploited vulnerabilities, one exposed: Risk alone never goes above 3 |
| `silent_sensor` | a silent canary raises the level to 2 and degrades confidence; recovery, then the 48 h dwell |

A scenario the model does not meet yet carries `known_gap:` with the reason. CI then checks that it still fails, and asks for the marker to be removed once a calibration fixes it.

A scenario can also label episodes for `seetact ai eval` (ADR 0047): `triage: [{actor: 198.51.100.66, at: 2h11m, expect: [intrusion_likely]}]` names the actor's episode as of that moment and the hypotheses a triage may give for it. The engine ignores these labels, and `inventory: [{vendor, product, cves}]`, what the site runs for the evaluation only. For `seetact ai eval --role investigation` (ADR 0060) a label may add `checks: [asset, vulnerability]`, the investigation's checks that should change the reading; an inventory product may add `version`, `addresses`, `hostnames` and `exposed`; `history: [{days_ago: 1-90, source, category, type, actor, target, outcome, count}]` lists older events only the checks read; and `assets: [{ip or hostname, name, exposed, criticality}]` the site's devices. For `seetact ai eval --role response` (ADR 0072) a label may add `expect_actions: [block_network]`, the actions of the catalogue that answer the episode (`[]`: nothing should be done; harmless episodes default to `[]`). The engine never reads them.

## Robustness: properties, adversarial cases, load
The examples of each rule show that it does what it says. Generated tests (`tests/test_correlation_properties.py`) check what must *not* change its result, using every "fire" example of the shipped rules as the attack:
- **Noise from other actors and targets** (any category, any meaning, anywhere in the attack's time span) does not change the attack's hits, and no hit ever mixes the attack with the noise.
- **Moving the attack in time** changes nothing.
- **An event delivered twice** counts once.
- **A continuous attack** is exactly one hit however long it lasts, and making it longer never removes a detection (`tests/test_correlation_refresh.py`).

Adversarial cases: a flood of generated actors meant to evict the real attack's state either leaves the attack detected or makes the rule report saturation (confidence degrades), and never produces a false hit; scattered events from thousands of actors (internet background) fire nothing.

`seetact rules bench [DIR] [--events N] [--actors N] [--seed S] [--json]` feeds a seeded synthetic stream through the rules and reports events per second, the correlator's peak memory, the groups and open hits it holds, and per rule the hits, refreshes and saturations. Run it on the hardware you deploy on. The stream mixes every kind of event at random, so its hit counts measure load, not precision.

Measured on the reference small hardware (Raspberry Pi 5, 4 GB, arm64, image `main` of 27 November 2026, 11 rules):

| | Raspberry Pi 5 | x86-64 development machine |
|---|---|---|
| `rules bench` (100 000 events, 20 000 actors) | about 17 600 events/s, peak 14.5 MiB | about 36 000 events/s |
| `rules bench --worst-case` | 612.8 MiB per site, 5 305 bytes per two-entry group | the same bytes per group |

A small company sends a few events per second at most, so the correlator is not the bottleneck. The worst case is the same on both architectures, so the startup check means the same on a Pi as on a server. Saturations in the synthetic run come from its 20 000 random actors, more than a rule's 10 000 groups: they show that saturation is declared, not that the rules miss anything at real volumes.
