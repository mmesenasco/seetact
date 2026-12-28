# ADR 0023 — Third-party data: open sources preloaded, everything else BYO-key

- Status: Accepted
- Date: 2026-11-24
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Extends: ADR 0006 (plugins), ADR 0021 (core feeds)

## Context
Many useful sources (IoC feeds, exposure reports, CTI) have terms that forbid redistribution, limit commercial use, or bind the data to the registered user's own network. A product that fetches such data once and serves it to its customers becomes a data intermediary: it carries the licence risk, the cost and the liability for every customer. ADR 0009 already makes AI providers bring-your-own-key for similar reasons.

## Decision
- **Teufelsberg is never an intermediary for third-party data.** Each installation fetches data directly from the provider. No Teufelsberg-operated service redistributes, proxies or caches third-party feeds for customers.
- **Community Edition:** only open sources whose terms allow redistribution and use by third parties are preconfigured and enabled out of the box (for example CISA KEV, NVD, EPSS with attribution to FIRST, EUVD, Spamhaus DROP/EDROP). Every other source is available but needs the user's own key or registration.
- **Commercial edition:** **BYO-key only** for every source that needs registration or has commercial clauses. The licence relationship stays between the user and the provider.
- **Per source, the integration documents** its terms as checked at release (date, link), whether it is preloaded or BYO-key, and any attribution it requires. The attributions appear in the UI where the data is shown.
- **Keys** are outbound credentials and are stored as ADR 0020 prescribes (from files in YAML, or encrypted at rest when entered through the API or UI). They are never written to logs or evidence.
- **Terms change:** a source whose terms no longer allow preloading becomes BYO-key in the next release. This is noted in the CHANGELOG, and a configuration that relied on the preload keeps working only if the user supplies a key.

## Consequences
- No licence, cost or liability exposure from third-party data for the project or a future company. The same code serves both editions; only the default configuration differs.
- Users see what they rely on and under which terms, which also supports their own supplier assessments (NIS2 supply-chain duties).
- Setup needs one extra step for BYO-key sources. Onboarding must make entering a key as simple as connecting a source.
- The list of preloaded sources is a release checklist item, verified against the providers' current terms (`docs/design/integrations-roadmap.md`).
