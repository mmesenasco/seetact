# ADR 0057 — The site's own public addresses

- Status: Accepted
- Date: 2026-12-09
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Relates to: [ADR 0022](0022-alert-level-scoring-model.md), [ADR 0023](0023-third-party-data-and-byo-key.md), [ADR 0025](0025-cyber-resilience-act-posture.md), [ADR 0031](0031-runtime-settings.md), [ADR 0040](0040-ioc-feeds-and-peer.md), [ADR 0054](0054-derived-events.md)

## Context
Many small sites have fixed public addresses from their provider. seetact had no place for them: `domains` refuses addresses, and `internal_networks`, `protected_ranges` and `ot_networks` mean other things. So an event from the site's own address (hairpin traffic, a check made from outside) looked like an attack, and nothing could tell whether the site's address had landed on an indicator list. The trigger `exposure.own_address_compromised` (ADR 0022, minimum level 4) existed, but no component produced its events.

## Decision
1. **A per-site list `public_addresses`**: addresses or blocks up to /24 (IPv6 /48), only addresses routed on the internet (`is_global`: private, documentation, loopback, link-local, multicast and reserved ranges are refused), at most 16. Set in the configuration file (which wins), in Settings → Site or with `PUT /api/v1/sites/{site}/settings/public_addresses` (`admin` scope), like the domains (ADR 0031): revision-checked, audited in clear on the site's chain (the organisation's addresses are not personal data), applied to new events at once. A site whose address changes leaves it empty or updates it through the API.
2. **Events from them are the site's own.** The ingest marks an event whose outside actor is one of them with the core attribute `own_address` (a plugin's value is dropped). Such an event is not matched against the indicator lists as an attacker, does not count as an attack on the live display, and its explanation says so (ADR 0055).
3. **Reputation against the lists already loaded.** Each time an indicator list is read (any indicator source: list, TAXII, MISP), the core compares the site's addresses with it, so an address added in the settings is checked at the next read of each list. An address on a list produces one `exposure.compromised.<list>` event (category `network`) with the list, its kind and context, once per address and list while it stays listed, and one `exposure.cleared.<list>` when it leaves. The source's state keeps only digests of the addresses it has reported, never the addresses. The existing trigger then raises the level. No new data is fetched.
4. **Exposure from outside comes later, with the user's own key.** Seeing which ports and services the internet sees on these addresses is a reading of third-party data, never a scan by seetact, which does not inspect or probe traffic itself (ADR 0025: detection stays in external engines, which keeps seetact out of the CRA's Class II). Shodan's InternetDB is free for non-commercial use only and may not be used to build a product sold for money, so seetact does not use it by default (ADR 0023); a later source reads Shodan or Censys with a key the user provides (ADR 0058).

## Consequences
- The site's own traffic no longer inflates attack counts or matches lists as an attacker.
- A site whose address ends up on a list it already reads sees it as a level-4 situation, with the list that names it.
- A site with a dynamic address gets neither until it keeps the list up to date.
