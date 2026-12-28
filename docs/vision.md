# seetact — product vision

Owner: Massimiliano Mesenasco — product vision, scope and decisions.
Decisions are recorded in docs/adr/; each ADR names its decision-makers.

## Why this product exists
European SMEs already run security tools — a firewall, an IDS, a honeypot,
Microsoft 365 — but nobody has the time to read them together. What they lack
is not another detector, it is order: **what matters now, why, and what to do
next.**

seetact collects the findings of the tools a company already has and turns
them into one alert level from 1 to 5, with a confidence state and a
plain-language explanation of every change. As the level rises, an
AI-assisted virtual SOC helps with triage, investigation and reporting.
A human always decides.

## Who it is for
In priority order:
1. **SOHO and SMEs**, especially in Italy and Europe: manufacturing, food and
   beverage, chemicals, small utilities, logistics — companies with IT and OT
   on site, small IT teams and NIS2 obligations.
2. **MSPs and small IT providers** that serve them.
3. **Homelab users**, who get the Community Edition for free.

## Principles
- **Deterministic first.** The alert level is computed by explainable,
  replayable rules. AI never sets the level; it is engaged only at the
  highest levels (4 and 5) and every function below that works with no
  external dependency.
- **Silence is not safety.** A source that goes quiet lowers the confidence;
  it never makes the situation look calmer.
- **A human is always the incident manager.** AI proposes, people approve, or approve in advance the narrow, reversible actions it may take alone (experimental, off by default, ADR 0048).
  Leaving the highest level always requires human confirmation.
- **A decision layer, not a SIEM.** No general log storage or search; we
  correlate the findings of existing tools and export to a SIEM when needed.
- **Detection stays with the tools you already run.** seetact correlates;
  it does not inspect or filter traffic itself.
- **Bring your own AI and your own keys.** We ship no models and resell no
  data. Users connect their own AI providers — local, EU or non-EU, labelled
  as such — and their own keys for any third-party data source.
- **European by design.** Processes follow ISO/IEC 27035 and support NIS2
  workflows (incident register, 24h/72h/1-month reminders, draft reports).
  We describe workflows; we never promise compliance.
- **Evidence you can verify.** Hash-chained audit and level history,
  personal data pseudonymized in the evidence, GDPR retention by design.
- **Security by design, CRA-ready.** Developed against the Cyber Resilience
  Act from day one: secure defaults, SBOM, vulnerability
  handling.
- **Business-grade, not a gadget.** A distinctive visual language, but the
  product must look and behave like serious enterprise software.

## Editions
- **Community Edition** — AGPL-3.0, full core, only open data sources that
  allow redistribution, preconfigured.
- **Commercial edition** — separate licence from the copyright holder, for
  businesses and MSPs: compliance helpers, multi-site management, support.
  Same core, never a crippled one. Third-party data is BYO-key only.

## Roadmap
- **v0.1 — Observe.** Alert level, confidence, explanations, web UI, business
  notifications (Teams, Slack, email, webhook), metrics, SIEM export.
  No AI calls, no write actions.
- **v1.0 — The SME offer.** About twenty integrations chosen for what
  European SMEs actually run (FortiGate, OPNsense, Sophos, WatchGuard,
  Microsoft 365, Wazuh, Suricata, national CERT feeds), layered asset
  inventory with passive-only discovery for OT, AI-assisted triage with
  human approval.
- **v1.x — MSPs and multi-tenant**, then enterprise and OT/critical
  infrastructure integrations.

## What success looks like
An SME owner or an MSP technician glances at one screen, sees the level,
understands why, and knows what to do next — without having had to become
a SOC analyst.