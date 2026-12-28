# ADR 0002 — Product scope and v0.1 boundaries

- Status: Accepted, amended by [ADR 0028](0028-business-grade-outputs.md) (outputs) and on 2026-12-01 (done criterion, below)
- Date: 2026-11-18
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

## Context
Target segments, in priority order: (1) SOHO and SMEs, (2) the MSPs and small IT providers who serve them, (3) homelab users. The first test environment is a reference installation, not the primary market. The full vision (AI-assisted SOC with remediation) is large; value must be proven early and safely.

## Decision
**Product:** a self-hosted layer that ingests signals from existing security tools, computes an explainable alert level, and escalates to an AI-assisted virtual SOC as the level rises. It orchestrates existing tools; it is not a SIEM, EDR or firewall.

**MVP roadmap:**
1. Data model and scope
2. Application skeleton (container, CI, multi-arch builds)
3. Collectors: CrowdSec LAPI, OpenCanary webhook, CISA KEV matched against a declared inventory
4. Deterministic alert level engine
5. Outputs: MQTT discovery sensor (Home Assistant), generic webhook, minimal web UI
6. Shadow mode: run observe-only for 2–3 weeks, plus an event replay tool for tuning
7. AI triage with user-supplied models (recommendations only)
8. First actuator (CrowdSec decision with TTL) behind human approval
9. Release hygiene: docs, threat model, sample config, CI

**v0.1 = steps 1–6.** No AI calls and no write actions in v0.1. v0.1 is done when the level runs stably for two weeks on the reference installation and every level change has an explanation that holds up in review. *Amended 2026-12-01:* one week, on the release candidate for 0.1.0; a fix that changes how the level is computed restarts the week.

## Consequences
- v0.1 is useful without any AI provider and carries no remediation risk.
- The data model must already anticipate actions, incidents and AI roles (ADRs 0007–0009) even though they ship later.
