# ADR 0032 — Syslog ingestion

- Status: Accepted
- Date: 2026-11-25
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: [ADR 0006](0006-plugin-model.md) and [ADR 0014](0014-plugin-api-boundary.md) (a third collector mode besides push and pull), [ADR 0020](0020-runtime-managed-sources-and-credentials.md) (credentials of a syslog source); docs/development.md, "Inbound webhooks require authentication"

## Context
Most firewalls and appliances that SMEs run send their security events only, or most easily, over syslog. This covers FortiGate, SonicWall, Stormshield, OPNsense, Sophos, WatchGuard and Synology. The integrations roadmap puts a syslog collector first (P0, #1): each firewall then becomes a parser and a filter on one collector, not a new integration.

Syslog differs from our HTTP push in three ways:
- **It has no authentication of its own.** RFC 3164/5424 over UDP or TCP carries no token. Only TLS (RFC 5425) can authenticate, and only the server unless the sender presents a certificate. Many devices cannot present one.
- **It is a stream, not a request.** There is no response in which to refuse, and over UDP the sender never learns that a message was dropped.
- **It carries everything.** A firewall's syslog is mostly traffic logs. We want security events only (ADR 0013).

## Decision
**A listener in the core, sources as parsers.**
- The core runs one syslog listener per transport:
  - TLS, port 6514;
  - TCP, port 5514;
  - UDP, port 5514. UDP is off by default.

  The container runs without privileges, so the ports are above 1024. Compose and Swarm map 514 to them where needed.
- TCP and TLS accept octet counting and newline framing (RFC 6587).
- The listener reads the RFC 3164 or RFC 5424 header and hands the message to the source it belongs to.
- A syslog source is a source like any other (ADR 0020), with `transport: syslog` and a plugin that parses message bodies. A plugin gets a new optional method, `parse_syslog(message) -> list[EventIn]`, and still talks to the core only through `PluginContext` (ADR 0014).
- Presets are plugins:
  - `syslog-generic`: CEF, LEEF, JSON, or key=value with a declared mapping, like the webhook mapping;
  - `suricata`: EVE JSON;
  - firewall parsers (`opnsense`, `fortigate`, …).

**Who may send (the exception to "inbound requires authentication").** Every syslog source must declare how its sender is recognised, and there is no default.
- **`tls-client-cert`** (recommended): mutual TLS. The sender's certificate fingerprint is bound to the source; an unknown certificate ends the TLS handshake.
- **`address`** (TCP or UDP): a non-empty list of sender addresses or networks, bound to exactly one source per address.
  - Over TCP the handshake makes spoofing hard on a LAN.
  - Over UDP the address can be forged. The UI and docs say so, and UDP must be enabled explicitly per installation.
  - A sender on the internet is refused at configuration time unless TLS is used.
- A message from an address or certificate that matches no source is dropped and counted per sender address, with a rate-limited log line. It never reaches a parser. The count appears in `/metrics` and on the Sources page, as a request with a wrong token does today.

**Signals, not logs (ADR 0013).**
- A preset declares which messages are security events and drops the rest **before** they become events.
- Dropped messages are counted in the source's rollup window (a new `filtered` counter, next to `accepted`, `deduplicated`, `aggregated` and `rejected`), so a filter that throws everything away is visible.
- Raw messages are not stored by default (`store_raw: false`), because traffic logs are bulk personal data.

**Limits.**
- A message is capped at 64 KiB. Longer ones are truncated and marked, never split into two messages.
- Each sender has a connection limit and a message rate limit (`hard_limit_per_min` applies per sender). Above `soft_limit_per_min`, events are aggregated as for HTTP. Messages a sender sends beyond the hard limit are dropped and counted, never silently.
- TCP and TLS have an idle timeout, and the total number of connections is bounded.

**Freshness.** Silence is not safety. A syslog source gets an `expected_freshness_s` like other sources. Firewalls that only send on events can be configured to send a periodic heartbeat; where they cannot, the default is 24 h.

**Time.** The time base stays `received_at` (`docs/development.md`). The header time becomes `observed_at`, and it is display-only, because device clocks drift and RFC 3164 has no year or time zone.

## Consequences
- One collector serves the firewall short-list. Each new device is a parser, a filter and fixtures.
- **The one ingest path without per-message authentication** is bounded by explicit sender binding, by refusing unknown senders, by counting everything dropped, and by preferring TLS. The threat model gains a row on syslog spoofing.
- The listener is a long-running network service in the core. It needs its own tests for framing, malformed input, slow senders and floods, and it shares the instance lock: only the active instance listens.
- Deployments expose one or two more ports. Kubernetes needs a Service for them.
- The rollups gain a `filtered` counter: a migration, and the ingest checks count it.
