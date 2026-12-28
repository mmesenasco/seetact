# ADR 0024 — Licence: AGPL-3.0 Community Edition with a separate commercial licence

- Status: Accepted, implemented by [ADR 0074](0074-publication-and-contributions.md) (published 2026-12-21, CLA in force)
- Date: 2026-11-24
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Supersedes: ADR 0016 (the deferral; its points 1–3 stay in force)
- Amends: ADR 0010

## Context
ADR 0016 deferred the commercial decision while keeping every option open (module boundaries, no compliance promises, CLA). The direction is now chosen: an open Community Edition that SMEs, MSPs and homelab users can run and audit, and a paid edition for businesses, without letting a third party run a closed hosted fork of the community code.

## Decision
- **Community Edition under AGPL-3.0.** Network use counts as distribution, so anyone offering a modified Teufelsberg as a service must publish their changes.
- **Separate commercial licence (dual licensing)** from the copyright holder, for the commercial edition and for users who cannot accept the AGPL. The separable modules of ADR 0016 point 1 (`compliance/`, `hub/`) are where commercial-only features may live.
- **CLA stays mandatory** for external contributions (ADR 0010). It is what makes dual licensing possible, and it must exist before the first external contribution is accepted.
- **Dependencies stay permissive** in shipped code (ADR 0010). AGPL for our own code does not relax this: a GPL or AGPL dependency would bind the commercial edition too. Copyleft tools remain integrations with separate services that the user runs.
- **Effective on publication** ([ADR 0074](0074-publication-and-contributions.md)): the `LICENSE` file, the SPDX headers and the `pyproject.toml` licence field.
- **Points 1–3 of ADR 0016 stay in force** (module boundaries, no compliance promises, contribution posture). Point 4 (the deferral) is replaced by this ADR.
- **Commercial terms.** The commercial licence text, the trademark of the product name (distinct from code copyright) and their interaction with the CRA (ADR 0025) are set with professional legal advice when the commercial edition is offered.

## Consequences
- The community code cannot be taken into a closed hosted offer without either publishing changes or buying a licence.
- Some organisations avoid AGPL software; the commercial licence answers them.
- Every contribution needs a signed CLA, which slows the first external contributions; the CLA text is a prerequisite of publication.
- The editions share one codebase. The commercial edition differs by the separable modules and the default configuration (ADR 0023), never by a crippled core (ADR 0016).
