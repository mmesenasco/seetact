# ADR 0026 — Normalization: from OCSF-aligned fields to OCSF classes

- Status: Accepted
- Date: 2026-11-24
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Extends: `docs/design/data-model.md` (OCSF alignment), ADR 0013 (export)

## Context
`data-model.md` chose a minimal OCSF-aligned subset for v0.1: OCSF field names where they exist, nested objects flattened into `attributes`, and no OCSF classes. The v1.0 planning chose OCSF as the canonical model and STIX 2.1 for threat intelligence. These are two steps of one path, not a contradiction. OCSF (Apache-2.0) is now at 1.9.0 (August 2026). It is vendor-neutral, security-native (classes for detection findings, vulnerability findings, authentication, network, HTTP and DNS activity), and on its way to an ITU standard.

## Decision
- **v0.1 (current):** the OCSF-aligned subset of `data-model.md`, unchanged. Plugins map their source to the normalized event; severity is 0–100 (ADR 0022 gives the OCSF `severity_id` mapping).
- **v1.0: OCSF as the canonical event model, limited to the classes the v1.0 integrations need** (about 6–8: Detection Finding, Vulnerability Finding, Authentication, Network Activity, HTTP Activity, DNS Activity, Device Inventory Info, and possibly Account Change).
  - The event gains `ocsf_class_uid`, `ocsf_activity_id` and `ocsf_version` columns. Existing fields keep their names, so the change is additive, without renaming.
  - Each plugin's mapper is versioned (raw → OCSF). Sources that already use ECS (the Wazuh indexer) or their own format (Suricata EVE) are mapped from that format.
  - Teufelsberg's own fields (contribution to the level, approval state) go in a **Teufelsberg extension**, never in core OCSF attributes.
  - The target schema version is pinned per release and recorded in `config_version`.
- **Threat intelligence:** STIX 2.1 objects (indicators, vulnerabilities, reports) for intel exchanged with TAXII and MISP. IoCs observed internally become OCSF events that reference the STIX object.
- **Raw events:** kept according to each source's `store_raw` and `retention.raw_days` (ADR 0012), which allows re-mapping when a mapper changes. Raw is **not** kept unconditionally: some sources carry secrets in raw bodies (OpenCanary, data-model), and retention prevails.
- **Export:** OCSF JSON natively (ADR 0013). ECS and CEF are adapters towards SIEMs, planned for v2.0.

## Consequences
- v0.1 work is not thrown away: aligned names now make the v1.0 step mechanical.
- Each new integration from v1.0 on writes an OCSF mapper with fixtures, which raises the cost of a plugin slightly but makes exports and future correlation rules (ADR 0019, normalized fields only) portable.
- OCSF changes between minor versions; pinning per release and tests on mapper fixtures contain that.
