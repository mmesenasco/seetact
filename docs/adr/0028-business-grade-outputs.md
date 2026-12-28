# ADR 0028 — Business-grade outputs

- Status: Accepted
- Date: 2026-11-24
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: [ADR 0002](0002-product-scope-and-v0.1.md) (v0.1 outputs), [ADR 0004](0004-deployment-targets.md) (Home Assistant add-on), [ADR 0006](0006-plugin-model.md) (notifier examples), [ADR 0007](0007-actions-and-approval.md) (approval channels)

## Context
ADR 0002 listed an MQTT discovery sensor for Home Assistant as the first output of v0.1. The primary market, however, is SMEs and the MSPs that serve them (ADR 0002, segments 1 and 2). They do not run Home Assistant. They are alerted through email and collaboration tools (Microsoft Teams, Slack), they watch infrastructure with monitoring systems (Grafana/Prometheus, Zabbix, Checkmk, PRTG), and they archive security records in a SIEM (ADR 0013). An output that only homelab users can consume does not serve them.

## Decision
1. **Outputs follow the business channels.** In v0.1 they are:
   - **Notifications on level and confidence changes:** a generic webhook signed with HMAC-SHA256, Microsoft Teams (Workflows webhook with an Adaptive Card), Slack (incoming webhook) and email over SMTP with TLS. Delivery goes through an **outbox** written in the same transaction as the change: a receiver that is down delays a notification but never loses it, and a delivery that keeps failing is visible in the status API. Silence of the output is not safety either.
   - **A metrics endpoint** in the Prometheus text format, with a read-only token, for the monitoring systems MSPs already run.
   - The web UI and the API.
2. **The SIEM export** (syslog RFC 5424 over TLS, CEF; ADR 0013) follows, together with the JSONL export of the engine input log.
3. **Home Assistant is not a target.** There is no MQTT discovery output and no Home Assistant add-on. Homelab users read `GET /api/v1/level` with a read-only token or receive the webhook, with no dedicated work. MQTT remains a possible *ingest* mode for the generic collector (ADR 0006); this ADR is only about outputs.
4. **No consumer push channels.** ntfy, Telegram and Gotify are not built. Anything that accepts a webhook can still be reached through the generic webhook.
5. **Notifications are outputs, not actions.** They change nothing on the receiving system beyond delivering a message, so v0.1's "no write actions" rule (ADR 0002) holds. Approvals (ADR 0007) will use the web UI and API first. Teams, Slack and email approval prompts come later, built on the same API, instead of Home Assistant and Telegram.
6. **Least data.** A notification carries the level, the confidence, the reason, the triggers and the top contributions. Addresses and usernames (personal data, ADR 0012) are included only when a channel opts in. Values that come from ingested data are escaped for each channel's format (Adaptive Card and Slack markup, email headers).
7. **Secrets stay in files.** HMAC keys, SMTP passwords and channel URLs that act as credentials (Teams, Slack) are read from secret files, never from the YAML itself.

## Consequences
- v0.1 delivers alerts where an SME or MSP already looks, and its monitoring can scrape the level without a custom integration.
- The roadmap loses the Home Assistant add-on and the ntfy/Telegram notifiers. Homelab users keep the API and the webhook.
- The outbox is a new operational table. Delivered and abandoned rows are deleted after a short retention.
- Teams' Workflows webhook accepts only Adaptive Cards since the Office 365 connectors were retired (2026). The card format is the one documented by Microsoft and must be rechecked when Microsoft changes it.
