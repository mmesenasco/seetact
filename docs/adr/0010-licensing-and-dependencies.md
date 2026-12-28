# ADR 0010 — Licensing and dependency policy

- Status: Accepted, amended by ADR 0024 (licence chosen, effective on publication) and ADR 0036 (copyleft programs as separate processes); repository published by ADR 0074
- Date: 2026-11-18
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

## Context
The project may become open source, open core, or a commercial product. That choice is open, and it must not be foreclosed by early dependency or contribution choices.

## Decision
- **Repository:** licensed as ADR 0024 decides, in force since publication (ADR 0074).
- **Contributions:** no external contributions without a CLA (keeps relicensing possible).
- **Dependencies:** permissive licenses only in shipped code (MIT, BSD, Apache-2.0; LGPL reviewed case by case). No GPL/AGPL code embedded. Copyleft tools may be integrated only as separate services the user runs, through their APIs.
- **n8n** and other source-available tools are never core dependencies; optional integrations at most.
- **Tracking:** SBOM generation and license checks in CI.
- AI model weights are not shipped (ADR 0009), so model licenses are the user's choice.

## Consequences
- Open source, open core and closed distribution all remain possible.
- Some convenient libraries may be off-limits.
