# ADR 0021 — Threat-intelligence feeds are core components

- Status: Accepted
- Date: 2026-11-24
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: ADR 0014 (plugin boundary)

## Context
CISA KEV (ADR 0002, ADR 0005) is matched against the declared inventory and must remember, per inventory item, which entries it has already reported, so that only new ones raise events and the first evaluation becomes one baseline summary. Both the inventory and that state are in the database, which the plugin boundary (ADR 0014) deliberately keeps away from plugins. Three ways out were weighed: widen `PluginContext` with inventory reads and persistent state; let a plugin fetch the catalogue and hand it to the core for matching; or treat feeds as part of the core.

## Decision
- **Feeds that need core data are core components**, like the alert-level engine: code under `teufelsberg/feeds/`, reviewed and shipped with the core. The first is `kev`.
- They are still **configured, monitored and managed as sources** (`plugin: kev` in YAML or through the API, ADR 0020): freshness, status, errors and evidence work as for any other source, and a feed reaches events only through the normal ingest pipeline.
- Besides the plugin context, a core feed receives a `FeedCore` (database sessions, its site and source). Only the exact classes listed in the core get it: an entry point or registration cannot take a core feed's name or register a subclass of one, and a subclass built by hand is not treated as a core feed. The plugin API that third parties will see (ADR 0014) does not change.
- Fetched content is third-party input as everywhere else: size-capped, schema-validated, rejected whole when it cannot be trusted, and a failure degrades freshness. It never reads as "nothing found".

## Consequences
- KEV matching and its baseline stay in one place, with the state next to the inventory, and no plugin gains access to the database.
- Feeds are not pluggable by third parties. One that needs no core data can still be a normal plugin; one that does needs a core change, and review.
- A later feed (other catalogues, NVD enrichment in v0.2) follows the same pattern.
