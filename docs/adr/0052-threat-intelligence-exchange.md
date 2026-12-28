# ADR 0052: Threat-intelligence exchange: TAXII 2.1 and MISP as indicator sources

- Status: Accepted (amends 0040); amended by [ADR 0054](0054-derived-events.md)
- Date: 2026-12-07
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

## Context
ADR 0040 added one generic indicator feed: a list of addresses, or CSV, fetched from a URL with the user's key. CERTs, sector ISACs and the MSPs that serve our users rarely publish a plain list. They share indicators through TAXII 2.1 servers carrying STIX 2.1 objects (national CERTs, OpenCTI), or through MISP instances. Our users can reach these sources, but seetact cannot read them.

Both formats carry more than addresses: domains, URLs, file hashes, and indicators with a validity period, a revocation flag and a kill-chain phase. The events seetact correlates normalize addresses only (`actor`, `peer`; ADR 0040). Domains, URLs and hashes would have nothing to meet.

Sending sightings back to a MISP instance would be a write action on an external system, which ADR 0002 rules out until an actuator ships, and it would share personal data (addresses seen on the site).

## Decision
1. **Two more indicator sources, on ADR 0040's machinery.** Two new core feeds produce the same per-feed list of addresses and networks as `ioc-feed`, and keep its rules:
   - each fetch replaces the feed's list atomically;
   - a fetch that fails, or a list that cannot be trusted, keeps the last good list and degrades the feed's freshness;
   - private ranges and networks that are too wide are skipped, and each feed has a cap on its indicators;
   - matching happens at ingest, with the 7-day look-back when indicators are added;
   - every installation brings its own servers and keys: no preset and no key from the project (ADR 0023).
2. **TAXII 2.1 (`taxii-feed`).**
   - **Options:** the API root URL, a collection id, and HTTP basic or a key header, with the secret from a file or the source's credentials (ADR 0020).
   - **Polling:** the feed reads the collection's objects page by page (`next`, `more`) and asks only for objects added since the last successful read (`added_after`). A full read is repeated once a day, so the list never drifts from the server's.
   - **Which indicators count:** STIX 2.1 `indicator` objects whose pattern compares an `ipv4-addr` or `ipv6-addr` value, with `=` or `IN` (`[ipv4-addr:value = '198.51.100.7']`). Indicators that are revoked or past `valid_until` are dropped. An indicator whose kill-chain phase is `command-and-control` marks its addresses as C2; the feed's own `kind` option covers the rest.
   - **Patterns are parsed with `stix2-patterns`.** It is maintained by OASIS (BSD-3) and brings `antlr4-python3-runtime` (BSD). It is kept up to date by dependabot. Only the comparisons on addresses are read from its tree. A pattern it cannot parse, or one that holds anything else, is counted and skipped.
   - The HTTP client is seetact's own: the protocol is three JSON calls, standard since 2021, and `taxii2-client` (last release 2021) is synchronous.
3. **MISP (`misp-feed`).**
   - **Options:** the instance URL and the key (from a file or the source's credentials).
   - **What is read:** the feed calls `/attributes/restSearch` for `ip-src`, `ip-dst`, `ip-src|port` and `ip-dst|port` attributes that are published and marked for detection (`to_ids`), from the last N days (default 90).
   - **Optional filters:** tags to include and tags to exclude.
   - **C2 marking:** attributes tagged with a command-and-control tag (`kill-chain:Command and Control`, or a tag the user names) are C2.
   - **No `pymisp`.** The client is seetact's own, for this one endpoint: `pymisp` is synchronous and large for this use. Should seetact need more of MISP (events, galaxies, sightings), `pymisp` is reconsidered.
4. **Addresses only, for now.** Domains, URLs and hashes are counted per feed and shown on its page, but not kept or matched until sources report them in normalized fields.
5. **Receive only.** seetact does not send sightings, events or indicators to TAXII or MISP servers: ADR 0002 forbids write actions, and the addresses seen are personal data. A way to share back is decided later, as a downloadable export or with the first actuator (ADR 0007, 0048).
6. **Hostile input.** Everything a server returns is untrusted:
   - each page and each body is size-capped, with a page limit per read;
   - a redirect is never followed with credentials;
   - strings are length-limited before parsing;
   - no server text reaches evidence, only snake_case error codes (ADR 0014).

## Consequences
- MSPs and companies that already receive indicators from a CERT, an ISAC or their own MISP can use them without converting them to a list.
- One new runtime dependency with its runtime: `stix2-patterns`, `antlr4-python3-runtime`, both BSD (ADR 0010).
- Two small clients to maintain, on protocols that have been stable for years.
- Indicators of other types wait for normalized fields. The count per feed shows what is being left out.
- Three pull requests: this ADR, the TAXII feed, then the MISP feed.
