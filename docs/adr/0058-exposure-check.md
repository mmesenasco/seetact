# ADR 0058 — Exposure check: what the internet sees, read with the user's key

- Status: Accepted
- Date: 2026-12-09
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Relates to: [ADR 0021](0021-core-feeds.md), [ADR 0022](0022-alert-level-scoring-model.md), [ADR 0023](0023-third-party-data-and-byo-key.md), [ADR 0025](0025-cyber-resilience-act-posture.md), [ADR 0057](0057-site-public-addresses.md)

## Context
ADR 0057 gave each site its public addresses and left one question open: which ports and services the internet sees on them. A small site rarely knows. A forgotten port forward, or a router or NAS that publishes its management page, is one of the commonest ways in. Internet-wide scanners already hold the answer. Shodan's InternetDB answers without a key, but its terms allow non-commercial use only, so seetact cannot use it on its own.

## Decision
1. **A core feed `exposure-check`** (ADR 0021: it reads the site's addresses and the KEV catalogue) asks **Shodan** (`/shodan/host/{ip}`, which uses no query credits) or **Censys** (Platform API host lookup) with **the user's own key** (ADR 0023). The key is a credential (ADR 0020). It is never sent through a redirect, and it never appears in a message (the HTTP client's request log is off). Daily by default (12 hours to 7 days).
2. **Reading, never scanning** (ADR 0025): seetact sends nothing to the addresses, and it never uses a provider's on-demand scan or live rescan. Detection stays with external engines.
3. **At most 32 lookups a read.** Blocks are expanded up to that, and the rest is counted as not checked and said.
4. **Events, compared read after read:**
   - the first good read is a baseline (`exposure.baseline`, one summary);
   - afterwards, `exposure.service_new` and `exposure.service_gone` for ports, and `exposure.cve_new` for a vulnerability the provider reports that is new, or that KEV lists since the last read;
   - more than 50 changes in a read end in one `exposure.more`.
   The source class is `exposure` (Risk, ADR 0022). The events name the address as their target, never as an actor: they are not attacks.
5. **Level:** a KEV-listed vulnerability on a public address is a trigger, `exposure.kev_on_public_address`, minimum level 3, Risk, held 7 days. This is the same weight as a KEV vulnerability on an inventory item marked `exposed`. A new port adds risk points only.
6. **No data is not "nothing exposed"** (silence is not safety). When the provider has nothing on an address, the explanation says so, and the ports seen before are kept, not reported as gone. A refused key or a rate limit stops the read and keeps the last state.
7. **What is kept:** the source's state holds digests of the addresses with their ports and vulnerability ids, never an address and never the provider's text. The events hold the provider's product name and version, cleaned and cut short, for the explanation. Explanations name the provider ("seen by Shodan"), as Shodan's terms ask.

## Consequences
- A site sees a new exposed service within a day, without opening any port to seetact or holding a scanner. The data and its licence stay between the user and the provider.
- Providers infer vulnerabilities from versions, so a patched system can be reported. The explanation says so, and the trigger's 7-day hold makes a false one cost little.
- Addresses beyond 32 a read, or without a fixed public address, are not covered. ADR 0057 already leaves a dynamic address to the API.
