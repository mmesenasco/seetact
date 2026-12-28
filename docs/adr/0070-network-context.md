# ADR 0070 — Network context for addresses: organisation, research scanners, CDN and proxy addresses

- Status: Accepted
- Date: 2026-12-13
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Relates to: [ADR 0010](0010-licensing-and-dependencies.md), [ADR 0019](0019-correlation-engine.md), [ADR 0023](0023-third-party-data-and-byo-key.md), [ADR 0025](0025-cyber-resilience-act-posture.md), [ADR 0041](0041-live-display.md), [ADR 0047](0047-ai-triage.md), [ADR 0055](0055-event-explanations.md), [ADR 0057](0057-site-public-addresses.md), [ADR 0060](0060-ai-investigation.md)

## Context
Most hostile events of a small site are internet background noise: research scanners, cloud-hosted scanning, botnets. A person, the AI triage and the live display all ask the same first question, "who is this?", and seetact answers only with a country. The organisation that announces an address (its autonomous system) says much more: a cloud or hosting provider suggests rented scanning infrastructure, a residential ISP something else. A sizeable share of the noise comes from research scanners (Censys, Shodan, Shadowserver, university projects), most of which name themselves in reverse DNS.

When a site sits behind a CDN or reverse-proxy service (Cloudflare above all, common on free plans) and its origin does not take the client address from the proxy's header, every tool at the origin (CrowdSec, the reverse proxy, the firewall) reports the proxy's addresses as the actors. The events then name the wrong actor, indicator lists never match, and a bouncer may block the CDN itself. Nothing tells the person.

Some sources already carry part of this (CrowdSec alerts have `as_name`), but not all, and each from its own database. Several free databases exist; their licences differ, and some are not usable in a product that is sold (share-alike, registration-only, or no licence at all).

## Decision
1. **Organisation from DB-IP "IP to ASN Lite".**
   - It sits beside the geolocation of ADR 0041: same service (`teufelsberg.geoip`), same monthly download into `data_dir/geoip/`, same rules on size, failure and an offline file of the user's own (`geoip.asn_file`).
   - Licence CC BY 4.0, checked on 2026-12-13 (db-ip.com, "IP to ASN Lite"). Every page that shows an organisation links to https://db-ip.com ("IP geolocation by DB-IP"), as for locations. `THIRD-PARTY-NOTICES.md` gets its row with the code that downloads it.
   - It is **the only source** of organisation data in seetact. What a collector receives (CrowdSec's `as_name`) stays in the event's attributes as received but is not used for display, aggregation or the AI input, so the answer does not depend on which tool saw the address. No MaxMind GeoLite2, IPinfo Lite (CC BY-SA) or IP2Location LITE (registration) data ships or is downloaded by seetact. A user may point `geoip.asn_file` at a file of their own under their own licence.
2. **Research scanners from forward-confirmed reverse DNS.**
   - seetact looks up the PTR name of a public actor address. It accepts a research-scanner label only when the name ends with a suffix in a short list kept in the repository (`teufelsberg/data/research_scanners.yaml`: suffix, operator name, operator's information page) **and** the name resolves forward to the same address. The owner of an address controls its PTR record, so a PTR alone proves nothing.
   - The list is ours (facts: domain suffixes and operator names), not a third party's dataset. Each suffix is checked on a real PTR record before it enters the list. Published IP ranges of scanner operators are not shipped; if they are ever used, they are read at run time from the operator, under its terms, as a feed.
3. **CDN and proxy addresses.**
   - seetact knows the published address ranges of the main CDN and reverse-proxy services: first Cloudflare, then Fastly, Amazon CloudFront and Bunny, each verified in the PR that adds it. It reads them **at run time** from the operator's own published list, once a day, under the operator's terms; they are not shipped. A failed read keeps the last good copy; with no copy, the label is "unknown".
   - An event whose actor is in such a range gets the label "CDN/proxy address (Cloudflare)". For that event the actor is **not** matched against indicator lists, not counted as an attacker on the live display, and not given to the AI as an attacker: the input says `actor_is_proxy: true`.
   - *Needs attention*, per source and once: "{source} reports Cloudflare addresses as attackers: configure the real client address at the origin (for Cloudflare, the `CF-Connecting-IP` header), so seetact and {source} see the visitor." It closes after 7 days without such events. The guides of CrowdSec and of the reverse proxy explain the setting.
   - The label never lowers the level or the confidence. An event stays an event; only its actor is known to be wrong.
4. **Addresses of the same network, seen together.** Scans often come from several consecutive addresses of one provider within the same minutes (13 December 2026: four consecutive addresses of one /24, the same probes against the same host within one minute, shown as four separate episodes).
   - Two actors are **neighbours** when they share an organisation (point 1) or, without one, the same /24 (IPv6 /48). A **group** is neighbours whose episodes overlap in time (within 10 minutes) and share a target or at least one event type.
   - Groups are worked out when read, like the rest of this ADR. They do not change how episodes are built, the level, the confidence or the correlations. A correlation rule on distributed activity from one network is a separate decision (ADR 0019), and should not turn background noise into a higher level.
   - **Event list:** a group shows as one row ("4 addresses of {organisation}, 00:21–00:22, on cloud.example: http-probing, http-sensitive-files, …"), opening to its episodes. An episode with another outcome (not blocked) stays visible inside the group, and the row says so.
   - **AI input and investigation:** the triage input gets `neighbours: {count, organisation_or_prefix, same_target, same_types}` for the episode's actor. The investigation check `related_actors` also returns neighbours from the same network, counted and listed with aliases (at most 10).
   - **Live display:** a group is one line in the feed with "×4 addresses", and one arc from its country.
5. **Worked out when read, never stored**, like locations (ADR 0041, amended):
   - organisation and scanner label are looked up when a page, the display or the AI input needs them, and cached in memory (bounded, with a time limit: 30 days for the organisation within one database version, 24 hours for reverse DNS);
   - nothing is written to events, episodes or the evidence chains;
   - private, documentation and the site's own public addresses (ADR 0057) are never looked up;
   - DNS lookups have a short timeout, a per-minute cap and a concurrency limit, and can be turned off (`network_context.reverse_dns: false`) for installations without outbound DNS. Turned off, the label is "unknown", never "not a scanner".
6. **Context, never a reason to look calmer.** Neither the organisation, the scanner label, the proxy label nor a group changes the level, the confidence or a correlation, and none ever lowers anything (*silence is not safety*). Attackers rent the same clouds and routers as researchers.
7. **Where it shows:**
   - the event and episode pages: "Organisation: DigitalOcean, LLC (AS14061)" and "Research scanner: Censys (reverse DNS confirmed)", with a link to the operator's page;
   - *What it means* (ADR 0055): one sentence for research scanners ("This address belongs to Censys, a research project that scans the whole internet; it is not aimed at you.");
   - the live display: the most active organisations next to the countries, and research-scanner events marked in the feed. They still count as hostile events: the display tells them apart but does not hide them;
   - the AI input (a new version of `teufelsberg.triage-input`): per external IP entity, `network: {asn, organisation, research_scanner, proxy}` with `"unknown"` where a lookup failed or is off. The prompt says that an organisation is context, not a verdict.

## Consequences
- Every hostile address gets a "who", from one source, for all collectors, with no key and no per-lookup cost.
- One more monthly download (a few MB, measured in the PR) and some outbound DNS queries, both optional.
- The organisation is only as good as DB-IP Lite's reduced coverage; "unknown" is shown as such.
- Sites behind a CDN with a misconfigured origin are told so, instead of collecting events against the CDN's addresses.
- One more daily download per CDN operator, small and optional.
- A short list of scanner suffixes to maintain; a scanner missing from it reads as an ordinary address, which is the safe side.
- Hosting/residential classification is not decided here: no list we can ship was found. The AI can tell large providers by name. A list written by us (AS numbers of the main cloud and hosting providers, as facts) may follow.
- Anonymising networks (Tor exits, commercial VPNs, relay services) are a possible further label, under the same rules, once the licence of a usable list is checked.
- External reputation (CrowdSec CTI, GreyNoise, AbuseIPDB) stays BYO-key (ADR 0023) and is a separate decision: an investigation check with a cache, never automatic for every event.
- Delivered in steps: this ADR; the organisation; research scanners; CDN and proxy addresses; neighbours; the AI input. Each step updates the user documentation it changes.
