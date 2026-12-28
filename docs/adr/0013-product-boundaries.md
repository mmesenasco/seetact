# ADR 0013 — Product boundaries: not a SIEM, SIEM-friendly

- Status: Accepted
- Date: 2026-11-18
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

## Context
Teufelsberg ingests, normalizes, stores and correlates security events, which overlaps with what a SIEM does. Without an explicit boundary the product would drift towards general log management (all logs, full-text search, long retention, hundreds of parsers) — a much larger product with established open-source competitors (Wazuh, Graylog, Elastic, Security Onion). Customers also need to know whether Teufelsberg replaces or complements their SIEM.

## Decision
**Teufelsberg is a decision layer, not a log platform.**

- **In scope:** security-relevant events needed to compute the alert level, investigate and respond; their short-term storage; correlation rules that drive the level; evidence (audit chain, level and confidence history, incidents).
- **Out of scope:** collecting all logs; full-text search over large volumes; long-term log archiving; dashboards over arbitrary log data; compliance log retention. NIS2 evidence is provided by the evidence chain (ADR 0012), not by a log archive.
- **SIEM integration both ways:**
  - *As a source:* collectors for existing SIEMs/IDS (e.g. Wazuh alerts, Suricata EVE) bring their high-value alerts in, not their raw logs.
  - *As a sink:* level changes, confidence changes, incidents and selected events can be exported (OCSF JSON, syslog/CEF) so a SIEM can archive and search them.
- **SOC display mode** is part of the product: a read-only, full-screen, auto-refreshing view (level, confidence, recent events, source status) for an always-on screen in an IT room or MSP NOC. It uses a read-only token, never an admin session (ADR 0015). Planned after v0.1's core UI.

## Consequences
- Event retention stays short and storage stays small; SQLite remains viable for SOHO/SME.
- Users with a SIEM keep it; Teufelsberg adds the level, the triage and the response layer on top.
- Feature requests for log search or archiving are answered with "export to your SIEM", which needs a good export path.
