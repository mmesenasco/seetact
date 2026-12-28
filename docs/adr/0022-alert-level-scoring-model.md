# ADR 0022 — Alert-level scoring model

- Status: Accepted
- Date: 2026-11-24
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Extends: ADR 0005 (deterministic alert level)
- Amended by [ADR 0030](0030-dismissing-an-event.md): a dismissal removes signals and lowers the level at once
- Amended by [ADR 0038](0038-scoped-exceptions.md): events matching a scoped exception produce no signal or trigger
- Amended: 2026-11-24, per-source cap scaled by the strongest active signal (found with the scenario bench)
- Amended: 2026-11-26, host names a requester chose count as targets only when the site recognises them (see "Amendment: requested host names")
- Amended: 2026-12-24 and 2026-12-28, IDS rules that match on an address alone (see "Amendment: address-list rules" and "Amendment: a device that reached a listed address")
- Amended: 2026-12-13, source class `cdn` for a CDN's own security products (see "Amendment: CDN sources")
- Amended: 2026-12-24, IDS rules that match on an address list alone carry no signal (see "Amendment: address-list rules")
- Amended by [ADR 0076](0076-reach-and-visibility.md): attempts from outside do not add up, and one fact seen by several tools counts once

## Context
ADR 0005 fixes the principles of the level (1–5, deterministic, decay, hysteresis, overrides, explainable, replayable) but not the model. The model was designed outside the repository ("Livello di allerta: modello deterministico", 19 Nov 2026) from established, deterministic practice: the Admiralty Code for source reliability, MISP-style decay, risk-based alerting (scores per entity), CISA SSVC for vulnerabilities, ATT&CK for late-stage activity, and levels defined by *conditions* rather than by a score alone. This ADR records that model so M4 can implement it. All numbers are starting values in a versioned configuration file, to be tuned with replay (ADR 0005) in shadow mode.

## Decision

### Levels
| Level | Name | Condition (summary) | AI (ADR 0009) |
|---|---|---|---|
| 1 | Normal | low risk, no relevant internal evidence | no |
| 2 | Attention | medium risk, or weak internal evidence | no |
| 3 | Alert | high risk, or medium internal evidence. **The highest level external context can reach** | no |
| 4 | Alarm | high internal evidence corroborated by ≥ 2 independent sources, or a direct trigger | yes |
| 5 | Incident | level 4 plus late-stage activity, or a confirmed compromise, or a declared incident | yes |

What each level activates (notifications, AI roles, NIS2 drafting) belongs to the features that consume it; actions always need approval (ADR 0007).

### Signal score
Each stored event yields one signal; repeats merged by ingest dedup or aggregation do not add score.

`s = V · F · C · R · 2^(−t / T½)`

- **V, severity (0–100):** the event's normalized severity. Plugins map their source's scale to it; for OCSF `severity_id` the values are Unknown 10, Informational 5, Low 20, Medium 40, High 70, Critical 90, Fatal 100.
- **F, source reliability:** Admiralty letter configured per source (A 1.0, B 0.8, C 0.6, D 0.4, E 0.2, F 0.5), with a default per plugin.
- **C, information credibility:** from the confidence the source declares (STIX confidence, MISP taxonomy), on the same scale; 0.5 when the source declares none.
- **R, relevance:** `exposure × asset criticality × inventory precision`, capped at 1.3.
  - Exposure: observed on an own asset 1.0; pertinent (product in inventory, sector, country) 0.5; generic 0.2.
  - Criticality: critical 1.3; normal 1.0 (default, also for unclassified assets); low 0.7.
  - Inventory precision: product and version confirmed 1.0; product or vendor only 0.7; device existence only 0.5. It does not apply to evidence observed directly on an asset.
- **Decay:** exponential, with a half-life per source (or per rule). A signal expires when its decayed score falls below the rule's floor.
- **Vulnerabilities:** V comes from a deterministic SSVC decision, not from CVSS. The inputs are exploitation (active if in KEV; PoC if EPSS ≥ 0.1 or a public exploit exists), automatable (CVSS vector AV:N, PR:N, UI:N), exposure and criticality. The outcomes map as Track 10, Track* 30, Attend 60, Act 90.

### Two dimensions, not one sum
- **Risk (E):** external context and posture, such as CERT advisories, IoCs not yet observed, KEV matches and exposed services. It measures how likely an attack is, not whether one is under way.
- **Evidence (I):** hostile activity observed on the site's own network (canary, IDS, endpoint, firewall, proxy, IoCs seen in internal logs). **It is the only path to levels 4 and 5.**
- An external IoC moves from Risk to Evidence when it appears in internal logs, with exposure 1.0.
- **Per-source cap:** a source's contribution saturates towards its cap, so one noisy source cannot raise the level alone. The cap scales with the **strongest active signal** of that source (per entity for Evidence), so any number of weak signals never weighs as much as one strong one:
  - `K'_k = K_k · V_max,k / 100`;
  - `c_k = K'_k · (1 − e^(−Σ_k / K'_k))`;
  - `Σ_k` is the sum of the source's active signals.
  
  *Amendment:* with the original constant cap, routine low-severity noise (an IPS probe every two hours, a failed sign-in every three) filled the identity and firewall caps and kept a quiet network at level 3 most of the week, against the calibration target below. With the scaled cap, all bench scenarios meet their expectations, including brute force, business email compromise and the ransomware chain.
- **Risk** is `E = min(100, Σ c_k)` over the Risk sources.
- **Evidence** is computed per entity (asset, address, user) with the same formula, then `I = min(100, max_e S_e + min(20, 5·n))`, where `n` is the number of other entities scoring ≥ 25. Many signals on one asset weigh more than the same signals spread out.
- Both are recomputed at least every minute, and on every input.

### Risk × Evidence matrix
Bands: Risk low < 25, medium 25–49, high ≥ 50. Evidence none < 15, low 15–34, medium 35–59, high ≥ 60.

| Evidence ↓ / Risk → | Low | Medium | High |
|---|---|---|---|
| None | 1 | 2 | 3 |
| Low | 2 | 2 | 3 |
| Medium | 3 | 3 | 4* |
| High | 4* | 4* | 4* |

\* 4 only if the Evidence comes from at least two **independent** internal sources (two rules of the same source do not count); otherwise 3. The "None" row is what keeps Risk alone at 3 or below.

**Level 5** needs at least one of the following:
- level 4 in progress plus an internal event mapped to a late ATT&CK tactic (successful Credential Access, Lateral Movement, confirmed Command and Control, Collection, Exfiltration, Impact);
- a direct trigger for a confirmed compromise;
- a manual incident declaration (UI or API, audited).

### Direct triggers
High-fidelity conditions impose a **minimum** level whatever the score. A trigger based only on Risk sources never exceeds 3. The initial set (the full table, including the OT triggers for the manufacturing verticals, is part of the default configuration):
- decoy credentials (honeytoken) used ⇒ 5;
- any canary interaction, except internal scanners on the allowlist and events matching a scoped exception (ADR 0038) ⇒ 4;
- an own address reported as compromised ⇒ 4;
- a successful connection from an internal asset to a known C2 (reliability ≥ B) ⇒ 4;
- an IoC (reliability ≥ B) observed internally ⇒ 3;
- a KEV CVE on an externally exposed asset ⇒ 3, on an internal one ⇒ 2;
- **a security sensor marked critical that goes silent beyond its freshness window ⇒ 2.** This comes on top of the confidence state, which always degrades for any stale source (ADR 0005, "silence is not safety").

Internal scanners on a configured allowlist (vulnerability scanner, blackbox probes) never fire canary or IDS triggers.

### Hysteresis and the way down
- **Up:** at once, skipping levels if needed (1 → 4 for a canary hit).
- **Down:** one level at a time. The step happens only after the level computed with a 20 % margin (both scores 20 % below the current band) has stayed lower for the dwell time, and no trigger still holds the current level:
  - 4 → 3 after 12 h;
  - 3 → 2 after 24 h;
  - 2 → 1 after 48 h.
- **5 → 4 only with a human acknowledgement** (UI or API, scope `admin`, reason recorded, audited). The acknowledgement allows the descent; it never lowers the level below what the inputs justify.

### Population period
After the first start, the level is shown as **calibrating** and capped at 3. Direct triggers stay active and can raise it to 4 or 5: an attack in the first hours must not pass unnoticed. The period ends when its conditions are met, with a minimum of 24 h and a maximum of 72 h (configurable):
- Risk sources: loaded at once, with their history;
- inventory: first complete pass of its discovery sources (a declared inventory counts at once);
- volume baselines: at least 24 h of data.

At the maximum, the UI shows the conditions still missing.

### Explanation and determinism
- Every level and confidence change stores its contributions (signal, rule, decayed score), the matrix cell, the triggers, the reason template and parameters, and `config_version` (ADR 0012; personal data only as vault tokens).
- The time base is `received_at` and the arrival order. Scores are IEEE-754 doubles rounded to integer milli-points at every stored step.
- Replay with the same `config_version` must reproduce the levels, triggers and contributions exactly, with scores within ±1 milli-point (transcendental functions may differ by one ulp between platforms).

### What v0.1 computes, and what stays neutral
v0.1 implements the whole structure: both dimensions, per-source caps, the matrix, corroboration, triggers, hysteresis, acknowledgement, the population period and explanations. Inputs it does not have yet take **declared neutral values**, listed in every explanation, so later versions refine the model without changing it:
- **R:** 1.0 for evidence from the site's own sensors. KEV matches use exposure "pertinent" × criticality normal × precision 0.7 (declared inventory), until the inventory gains criticality, exposure and discovery (ADR 0027).
- **Entities:** the event's target, else its actor, else the source.
- **SSVC:** exploitation is always active for KEV. Automatable is unknown (CVSS not yet available), and exposure is "not exposed" unless declared. A KEV match is therefore Attend (60).
- **ATT&CK:** the late-tactic condition for level 5 applies to events that carry `attributes.attack_tactic`. v0.1 collectors do not set it, so level 5 in v0.1 comes from the honeytoken trigger or a declared incident.
- **Volume baselines:** none in v0.1. The population period ends after 24 h unless configured otherwise.

### Calibration target
In a quiet network the level stays at 2 or below more than 90 % of the time, and level 4 without a real incident is rare (indicatively less than once a month). This is to be confirmed in shadow mode.

## Amendment: requested host names (2026-11-26)
Some sources name the target with what the client asked for: CrowdSec's `target_fqdn` is the HTTP Host header seen by the reverse proxy. That name is attacker-controlled. A scanner can invent any number of names: each became an entity, adding up to the entity bonus (+20), and the UI showed made-up names as if they were the site's own services. The proxy's default host, which answers requests to its bare address or with an unknown name, showed up as a target too.

- **Sites declare their domains** (`sites[].domains`, e.g. `[example.com]`, subdomains included).
- **A plugin says when its targets come from requests** (`targets_from_requests`, today CrowdSec). For those sources only, the core keeps a requested name as the target when it is under one of the site's domains or is a host name the inventory knows (asset host names).
- **Otherwise the event has no target:** the name is kept as `attributes.requested_host`, marked `target_unverified`, and shown as unverified. The signal weighs on the source (`source:<name>`) instead of on the name, so invented names add no entities. The proxy's default host is never a target, even without configured domains.
- **Without configured domains** names are kept as targets as before, and the Overview asks for the domains while such a source is active.
- **Entities** now read: the event's target, else the source when the target was an unverified requested name, else its actor, else the source.

## Amendment: CDN sources (2026-12-13)
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

A CDN's own security products (Cloudflare's WAF, bot checks, rate limits) act before a request reaches the site. What they report is real and useful, but it happens upstream and is mostly noise they already blocked. As `edge-detection` it would enter every rule written for tools on the site's own machines, and weigh like them.

Decision: a source class **`cdn`**, Evidence, reliability B, half-life 12 h, cap 15. Alone it never lifts Evidence out of "low", so a busy day at the edge stays at level 2 or below. Rules use it only where it was chosen, rule by rule; its first use is a correlation with the origin's own sensors (an address that reaches the origin around the CDN), in its own change. A source can still override its dimension and reliability.

## Amendment: address-list rules (2026-12-24)
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

Some IDS rules match on the sender's address alone, because a public list names it. They say who knocked, not what was sent. Scored like the rest of their class, a few of them a day would weigh like real attempts, and they repeat what the site's own indicator feeds already say.

Decision: these alerts have a type of their own, `suricata.reputation`. An event of that type gives no signal, fires no trigger and feeds no correlation rule, and the live display does not count it as an attack. It is stored and shown like any other event. The type is given only when the listed address opened the connection: when a device of the site opened it, the alert keeps its class, its severity and its weight.

## Amendment: a device that reached a listed address (2026-12-28)
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

The amendment above left an alert as it was when a device of the site had opened the connection. Read live, that names the device as the author of an attack, and gives the class's severity to a rule that looked at one address. Public lists also hold addresses of large providers, so ordinary browsing sets it off.

Decision: these alerts have the type `suricata.reputation_contact` and severity 20. Unlike `suricata.reputation` they are not context only: they give a signal and feed the correlation rules, because a device may be infected and the site may have no indicator list. The site's own lists decide what the contact is worth: when one names the address, `corr.ioc_seen_internally` and the C2 trigger act as before. An alert that does not say its direction keeps its class.

## Consequences
- The level answers two separate questions (how likely, how real), and a news item alone can never wake the AI.
- A single noisy source, or one rule firing repeatedly, cannot push the level past its cap. Levels 4 and 5 need corroboration or high-fidelity triggers.
- A security sensor that goes quiet can raise the level and always lowers confidence; it never makes the situation look calmer.
- Every number is configuration, every decision is reproducible, and every change explains itself, so tuning is a measurable activity (replay) rather than guesswork.
- Relevance, SSVC and ATT&CK inputs depend on later work (inventory layers, EPSS/NVD feeds, collector mappings); their neutral v0.1 values are explicit, so their arrival changes numbers, not the model.
