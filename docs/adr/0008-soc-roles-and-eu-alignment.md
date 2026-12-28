# ADR 0008 — SOC roles and EU regulatory alignment

- Status: Accepted, amended by [ADR 0071](0071-cases-and-ai-role-orchestration.md) (the incident register as cases; roles)
- Date: 2026-11-18
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

## Context
seetact's processes follow EU best practice and regulation as closely as possible. NIS2 (Directive (EU) 2022/2555) sets obligations — Art. 21 risk-management measures (including incident handling) and Art. 23 staged reporting of significant incidents (early warning within 24 h, notification within 72 h, final report within one month) — but does **not** define SOC roles. In Italy NIS2 is transposed by D.Lgs. 138/2024, detailed by ACN determination 379907/2025 (baseline security measures and significant-incident criteria). Role and process structure comes from incident-management standards, chiefly ISO/IEC 27035.

## Decision
**Role model (virtual SOC), process structure after ISO/IEC 27035:**

| Role | Implemented by |
|------|----------------|
| Monitoring & detection | Collectors + level engine (deterministic) |
| Threat intelligence | Feed collectors (e.g. CISA KEV) |
| Triage analyst (tier 1) | AI role `triage` |
| Investigation analyst (tier 2) | AI role `investigation` |
| Validator | AI role `validator` (independent model preferred) |
| Incident manager | **Always a human**: declares incidents, decides significance, approves actions |
| Responder | Actuators |
| Reporting & compliance | AI role `reporting` + templates |
| Lessons learned | AI role `postmortem`, human-validated |

**NIS2-oriented features:**
- Incident register with the "became aware" timestamp that starts the 24 h / 72 h / 1-month clocks, with reminders.
- Significance assessment helper with **country-configurable criteria**, Italy (ACN) first.
- Draft early warning, notification and final report pre-filled from collected data.
- Complete audit trail as evidence of incident handling and of the effectiveness of measures.

**Explicit limits:** no automatic submission to CSIRTs or authorities — a human decides and submits. Teufelsberg supports compliance; it does not guarantee it, and documentation says so.

## Consequences
- The data model needs incidents, their timeline, and links to events, actions and reports.
- Regulatory criteria live in versioned, per-country data files, not in code.

## Amendment (2026-12-14): cases
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

The incident register is a table of cases (ADR 0071): `draft` → `open` → `contained` → `closed`, or `discarded`. A draft, which seetact may open at level 4 or 5, is not an incident; it becomes one when a person opens it and gives the time the organisation became aware. The roles above gain `verify` (verification after an action or a fix), `desk` (questions and notes of the incident manager) and `lead` (framing a case); the responder's proposals come from the AI role `response`, and actuators perform them (ADR 0072).
