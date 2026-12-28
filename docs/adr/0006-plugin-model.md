# ADR 0006 — Plugin model: collectors, enrichers, actuators, notifiers

- Status: Accepted, amended by [ADR 0014](0014-plugin-api-boundary.md) [ADR 0020](0020-runtime-managed-sources-and-credentials.md) and [ADR 0028](0028-business-grade-outputs.md) (notifiers)
- Date: 2026-11-18
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

## Context
Integrations both read from and write to other systems. Write access is high risk; read access must be cheap to add.

## Decision
One plugin system with four distinct roles:
- **Collector** (read): ingests and normalizes events.
- **Enricher** (read, on demand): adds context to an event (IP reputation, whois, asset info). Called only when needed to save quota.
- **Actuator** (write): exposes declared actions (see ADR 0007).
- **Notifier** (output): MQTT/Home Assistant, webhook, email, Telegram.

A single connector (e.g. CrowdSec) may provide several roles, each with **its own credentials**. Read credentials are always active; write credentials exist only if the user explicitly enables the actuator (least privilege by construction).

Ingestion modes: **pull** (API polling), **push** (inbound webhooks), **stream** (MQTT, syslog).

Official integrations are **in-process Python plugins** discovered via entry points. A **generic webhook/MQTT collector** lets anyone integrate an external system without code.

## Consequences
- Plugins are versioned and tested with the core.
- Third-party code runs in-process; only reviewed plugins ship by default.
- Event normalization (common schema, see data model) is part of each collector's contract.
