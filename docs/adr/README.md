# Architecture Decision Records

Each ADR records one decision, its context and its consequences. ADRs are immutable once accepted: to change a decision, write a new ADR that supersedes the old one.

| # | Title | Status |
|---|-------|--------|
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-product-scope-and-v0.1.md) | Product scope and v0.1 boundaries | Accepted, amended by 0028 |
| [0003](0003-technology-stack.md) | Technology stack | Accepted, extended by 0017 |
| [0004](0004-deployment-targets.md) | Deployment targets and runtime model | Accepted, amended by 0028 |
| [0005](0005-alert-level-engine.md) | Deterministic alert level engine | Accepted |
| [0006](0006-plugin-model.md) | Plugin model: collectors, enrichers, actuators, notifiers | Accepted, amended by 0014 and 0028 |
| [0007](0007-actions-and-approval.md) | Actions, policy and approval | Accepted, amended by 0028, 0072 |
| [0008](0008-soc-roles-and-eu-alignment.md) | SOC roles and EU regulatory alignment | Accepted, amended by 0071 |
| [0009](0009-ai-integration.md) | AI integration: bring-your-own models per role | Accepted; amended by 0033, 0047, 0064 |
| [0010](0010-licensing-and-dependencies.md) | Licensing and dependency policy | Accepted, extended by 0016, amended by 0074 |
| [0011](0011-authentication.md) | Authentication and sessions | Accepted, amended by 0015, 0041 |
| [0012](0012-evidence-integrity-and-personal-data.md) | Evidence integrity and personal data | Accepted |
| [0013](0013-product-boundaries.md) | Product boundaries: not a SIEM, SIEM-friendly | Accepted |
| [0014](0014-plugin-api-boundary.md) | Plugin API boundary and third-party plugins | Accepted (amends 0006; amended: plugin state) |
| [0015](0015-token-scopes.md) | API token scopes | Accepted (amends 0011; amended by 0041) |
| [0016](0016-commercial-stance-deferred.md) | Commercial stance (deferred) | Superseded by 0024 (points 1–3 still in force) |
| [0017](0017-technology-stack-risks-and-revisit-triggers.md) | Technology stack: rationale, risks and revisit triggers | Accepted (extends 0003) |
| [0018](0018-image-distribution-and-gitops.md) | Image distribution and pull-based GitOps | Accepted (extends 0004), amended by 0029, 0074 |
| [0019](0019-correlation-engine.md) | Correlation engine | Accepted (extends 0005, 0013; amended: refreshes; asset, zone, chains, memory budget) |
| [0020](0020-runtime-managed-sources-and-credentials.md) | Runtime-managed sources and credentials | Accepted (amends 0004, 0006) |
| [0021](0021-core-feeds.md) | Threat-intelligence feeds are core components | Accepted (amends 0014) |
| [0022](0022-alert-level-scoring-model.md) | Alert-level scoring model | Accepted (extends 0005) |
| [0023](0023-third-party-data-and-byo-key.md) | Third-party data: open sources preloaded, everything else BYO-key | Accepted (extends 0006, 0021) |
| [0024](0024-licence-agpl-and-dual-licensing.md) | Licence: AGPL-3.0 Community Edition with a separate commercial licence | Accepted (supersedes 0016, amends 0010), implemented by 0074 |
| [0025](0025-cyber-resilience-act-posture.md) | Cyber Resilience Act posture | Accepted |
| [0026](0026-normalization-ocsf-evolution.md) | Normalization: from OCSF-aligned fields to OCSF classes | Accepted |
| [0027](0027-inventory-discovery.md) | Inventory built in layers, passive-only discovery for OT | Accepted |
| [0028](0028-business-grade-outputs.md) | Business-grade outputs: notifications, metrics, SIEM export; no Home Assistant | Accepted (amends 0002, 0004, 0006, 0007) |
| [0029](0029-continuous-integration.md) | Continuous integration | Accepted (amends 0018), amended by 0059 |
| [0030](0030-dismissing-an-event.md) | Dismissing an event as a test or a false positive | Accepted (amends 0022) |
| [0031](0031-runtime-settings.md) | Runtime settings and the Settings section | Accepted (amends 0004, ui-ia) |
| [0032](0032-syslog-ingestion.md) | Syslog ingestion | Accepted (amends 0006, 0014, 0020) |
| [0033](0033-ai-provider-clients.md) | AI provider clients written in house, not LiteLLM | Accepted (amends 0009); amended 2026-12-04 |
| [0034](0034-resolvable-identities.md) | Resolvable identities for identity sources | Accepted (amends 0012, 0014, 0015) |
| [0035](0035-inventory-observations.md) | Assets and the inventory observations channel | Accepted (amends 0014, 0032) |
| [0036](0036-copyleft-binaries-as-separate-processes.md) | Copyleft programs shipped in the image, run as separate processes | Accepted (amends 0010, 0024) |
| [0037](0037-episodes.md) | Episodes: events grouped by actor when read | Accepted |
| [0038](0038-scoped-exceptions.md) | Scoped exceptions for known actors | Accepted (amends 0022, 0030) |
| [0039](0039-microsoft-365-audit-collector.md) | Microsoft 365: audit collector with the least permission | Accepted |
| [0040](0040-ioc-feeds-and-peer.md) | Indicator feeds with the user's key, and the external peer of an event | Accepted (amends 0012, 0023); amended by 0054 |
| [0041](0041-live-display.md) | Live display: a wall screen with its own token, a threat map and tactical panels | Accepted (amends 0011, 0015; amended: geolocation is a core service) |
| [0042](0042-seetact-env-prefix.md) | Environment variables take the product's name: `SEETACT_`, with `TEUFELSBERG_` still read until 1.0 | Accepted |
| [0043](0043-response-guides.md) | Response guides: what to do now, and whom to call | Accepted |
| [0044](0044-weekly-digest-and-report.md) | Weekly digest and printable report, from one summary of a period | Accepted |
| [0045](0045-runtime-notification-channels.md) | Notification channels and the digest schedule from the Settings page | Accepted (amends 0028, 0031) |
| [0046](0046-builtin-https.md) | HTTPS served by seetact itself: self-signed or your own certificate | Accepted; point 1 amended by 0049 |
| [0047](0047-ai-triage.md) | AI triage of an episode (v0.2) | Accepted (amends 0009); amended 2026-12-04, 2026-12-13, 2026-12-28; amended by 0060, 0071 |
| [0048](0048-bounded-ai-autonomy.md) | Bounded AI autonomy, experimental and off by default | Accepted (amends 0007); amended 2026-12-05; amended by 0072 |
| [0049](0049-https-is-a-choice.md) | HTTPS is a choice, not a default of the shipped files | Accepted (amends 0046) |
| [0050](0050-source-liveness.md) | How seetact knows a source is alive: heartbeats and "liveness unknown" | Accepted (amends 0006) |
| [0051](0051-product-identifiers.md) | Product identifiers: CPE and PURL next to the name | Accepted (amends 0021, 0035) |
| [0052](0052-threat-intelligence-exchange.md) | Threat-intelligence exchange: TAXII 2.1 and MISP as indicator sources | Accepted (amends 0040); amended by 0054 |
| [0053](0053-declared-devices.md) | Devices you declare: named, kept until you remove them | Accepted (amends 0035) |
| [0054](0054-derived-events.md) | A list read after the fact marks events; it does not observe them again | Accepted (amends 0040, 0052) |
| [0055](0055-event-explanations.md) | What an event means: composed from data, never written per signature | Accepted |
| [0056](0056-crowdsec-scenario-catalogue.md) | CrowdSec's scenario catalogue explains CrowdSec events | Accepted |
| [0057](0057-site-public-addresses.md) | The site's own public addresses | Accepted |
| [0058](0058-exposure-check.md) | Exposure check: what the internet sees, read with the user's key | Accepted |
| [0059](0059-nightly-image.md) | One development image, built each night | Accepted, amended by 0074 |
| [0060](0060-ai-investigation.md) | AI investigation: rounds of read-only checks on seetact's own data | Accepted (amends 0047); amended 2026-12-13; amended by 0071 |
| [0061](0061-products-reported-by-sources.md) | Products a source reports about itself | Accepted (amends 0035) |
| [0062](0062-roles-and-site-access.md) | Roles and per-site access | Accepted (amends 0011, 0015) |
| [0063](0063-second-factor-and-single-sign-on.md) | Second factor and single sign-on | Accepted (amends 0011) |
| [0064](0064-local-helper-models.md) | Local helper models | Accepted (amends 0009) |
| [0065](0065-signals-about-seetact-itself.md) | Signals about seetact itself | Accepted |
| [0066](0066-security-keys.md) | Security keys as a second factor | Accepted (amends 0063) |
| [0067](0067-seetact-system-log.md) | seetact's own system log | Accepted |
| [0068](0068-vault-values-sealed.md) | Vault values sealed at rest | Accepted (amends 0012) |
| [0069](0069-split-vault-key.md) | The vault key split in three shares | Accepted (amends 0012) |
| [0070](0070-network-context.md) | Network context for addresses: organisation, research scanners, CDN and proxy addresses | Accepted |
| [0071](0071-cases-and-ai-role-orchestration.md) | Cases and AI role orchestration | Accepted (amends 0008, 0047, 0060) |
| [0072](0072-response-actions-and-actuators.md) | Response actions: catalogue, target resolution and actuators | Accepted (amends 0007, 0048); amended 2026-12-14 |
| [0073](0073-first-party-modules-and-the-regulatory-workflow.md) | First-party modules and the regulatory workflow | Accepted (implements 0016 point 1) |
| [0074](0074-publication-and-contributions.md) | Publication of the repository and external contributions | Accepted (implements 0024; amends 0010, 0018, 0059) |
| [0075](0075-guided-cases-and-outcomes.md) | Guided cases: four steps and a closed list of outcomes | Accepted (amends 0071) |
| [0076](0076-reach-and-visibility.md) | The level says how far someone got; what seetact sees is a measure of its own | Accepted (amends 0022, 0041); amended 2026-12-26 |
| [0077](0077-campaigns.md) | Campaigns: episodes tied by declared reasons | Accepted; amended 2026-12-28 |

Template: header (Status, Date, Decision-makers, Technical drafting), then Context → Decision → Consequences. Keep each ADR short. Decision-makers are always people; AI assistance is recorded as drafting only.
