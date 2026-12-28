# ADR 0040 — Indicator feeds with the user's key, and the external peer of an event

- Status: Accepted; amended by [ADR 0054](0054-derived-events.md)
- Date: 2026-11-27
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: [ADR 0012](0012-evidence-integrity-and-personal-data.md), [ADR 0023](0023-third-party-data-and-byo-key.md)
- Relates to: [ADR 0013](0013-product-boundaries.md), [ADR 0019](0019-correlation-engine.md), [ADR 0021](0021-core-feeds.md), [ADR 0025](0025-cyber-resilience-act-posture.md)

## Context
Three shipped rules wait for threat-intelligence indicators: `corr.ioc_seen_internally`, `corr.detection_then_c2`, and the planned "successful sign-in from a listed address" (R3). The plan was to preload abuse.ch. Its terms changed (effective 4 November 2025, updated 21 October 2026):
- free access to ThreatFox, URLhaus and MalwareBazaar is meant for non-profit use;
- commercial users generally need a paid subscription through Spamhaus;
- the terms grant no redistribution;
- an Auth-Key is required.

Feodo Tracker and SSL Blacklist stay CC0. Feodo Tracker is currently empty after law-enforcement takedowns, and SSL Blacklist lists certificates our sources do not carry. Our users are companies and MSPs, so a free abuse.ch feed for everyone no longer exists.

Indicators also need something to match. An event has an `actor` and a `target`. The external address that an internal host contacted is not normalized, so an outbound connection to a command-and-control server cannot meet a feed. Firewalls report that address in their detections (FortiGate `dstip`, Suricata `dest_ip`), and the collectors drop it today.

A firewall's traffic log would show every such connection. ADR 0013 already discards traffic logs.

## Decision
1. **One generic indicator feed, with the user's key (ADR 0023).**
   - A core feed `ioc-feed` (ADR 0021, class `ioc-feed`) fetches a list of indicators from a URL the user gives. The format is a plain list (one address or network per line, `#` comments) or CSV with a named column.
   - It can send a key the user supplies: in a header they name, or in the URL. The key is stored as ADR 0020 prescribes and never logged.
   - Teufelsberg ships **no preset and no key for a named provider**. The guide and the form name services only as examples in a caption, with their terms as checked at release: ThreatFox (abuse.ch; commercial use needs a Spamhaus subscription), Spamhaus DROP, a sector MISP feed exporting CSV. The licence stays between the user and the provider.
   - A user may configure several feeds, each with its own refresh interval (at least 15 minutes) and a cap on the number of indicators.
2. **Indicators are kept as the feed's current list, not as events.**
   - Each fetch replaces the feed's list atomically. An indicator stays only while the feed lists it.
   - A fetch that fails, or a list that cannot be trusted (over the cap, unreadable, empty when the previous one was not), keeps the last good list and degrades the feed's freshness. It never reads as "nothing listed" (*silence is not safety*).
   - v1 matches IP addresses and networks. Domains are kept for a later version, when sources report host names in a normalized field.
3. **The `peer` of an event.**
   - Collectors may set a new `EventIn.destination`: the address the event's actor reached.
   - The core computes `peer` as the external one of `actor` and `destination`. When the actor is internal, the peer is the destination; when the actor is external, the peer is the actor.
   - `peer` is a correlation field like `asset` (ADR 0019).
4. **`peer` is personal data handled like `actor` (amends ADR 0012).**
   - An external server's address is usually not personal data, but it can be: a home connection, an employee's VPN. So `peer` is kept in clear in events with the events' retention, like `actor`.
   - It is a vault token in evidence, and left out of exports and notifications unless personal data is included explicitly.
5. **Matching at ingest, and once more when a feed changes.**
   - When an event's actor or peer is listed, the core sets `attributes.ioc_match`, plus `attributes.c2_connection` when an internal asset reached the listed peer. The event keeps the feed's name, never the indicator list.
   - When a feed adds indicators, the core looks back over the last 7 days of events for actors or peers now listed and feeds those matches to the engine, so a sighting before the listing still counts (`corr.ioc_seen_internally` matches in either order).
6. **Traffic logs stay out (ADR 0013, ADR 0025).** Teufelsberg orchestrates the findings of other tools; it is not a SIEM. Firewall traffic logs remain counted and discarded, including connections to listed addresses. Indicators meet only events that a firewall, IDS, endpoint or identity source already produced, and the reputation lists built into most firewalls stay the place where traffic is checked.

## Consequences
- No contract, cost or redistribution risk for the project: every installation brings its own feeds and keys. A user without one gets no indicator rules, and Settings → Rules shows them as waiting for a source.
- The rules that wait for indicators become usable. A C2 connection with no detection from the firewall stays invisible, by choice. The guide says so and points to the firewall's own reputation lists.
- `EventIn.destination`, the `peer` field and the feed are separate pull requests: first the field and the collectors that set it (Suricata, OPNsense, FortiGate, Sophos, WatchGuard, SonicWall), then the feed and the matching, then the rules.
- The integrations roadmap and ADR 0023's example list of preloaded sources are updated: abuse.ch is no longer a preload candidate.

## Amendment: an internal destination is the target (2026-11-30)
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

An IDS alert for an exploit on SMB or RDP names no host: its plugin sets no target, and the core kept only an outside destination (as the peer). The machine that was attacked was lost, so no rule could say which asset an exploit aimed at.

Decision: when a plugin names no target and the event's destination is inside the site's networks, the core takes that destination as the target, for every plugin. An outside destination stays the peer, as above; a plugin's own target always wins. The attacked machine therefore also counts in rules that count targets (`corr.actor_many_assets`) and in the inventory's sightings, which is the more complete picture the product owner chose.
