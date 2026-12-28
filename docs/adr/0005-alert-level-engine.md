# ADR 0005 — Deterministic alert level engine

- Status: Accepted
- Date: 2026-11-18
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

## Context
The alert level gates everything else (AI engagement, action autonomy). It must be explainable, reproducible and resistant to manipulation.

## Decision
- **Scale:** levels 1 (normal) to 5 (critical), ascending, each with a colour. (Not DEFCON's inverted scale.)
- **Deterministic:** computed by rules and weights defined in YAML. AI never sets or changes the level; it may only annotate.
- **Dynamics:** signal scores decay over time; hysteresis makes the level rise fast and fall slowly; overrides can jump straight to a level (e.g. any OpenCanary hit from the LAN ⇒ at least level 4).
- **Explainability:** every level change is stored with the contributing signals, rule IDs and scores, and shown in the UI and API.
- **Indicators (initial):** internal — CrowdSec alert rate and rarity, honeypot hits, successful access after probing; external — CISA KEV entries matching the declared inventory. More (DNS filter, uptime, new devices) via plugins.
- **Tuning:** a replay tool re-runs recorded or synthetic events against the rules.

## Consequences
- The level is auditable evidence, usable in incident records.
- Rule tuning is a first-class activity; shadow mode (ADR 0002) exists for it.
