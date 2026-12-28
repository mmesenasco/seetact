# ADR 0014 — Plugin API boundary and third-party plugins

- Status: Accepted (amended 2026-11-27: plugin state)
- Date: 2026-11-18
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: ADR 0006

## Context
ADR 0006 runs official plugins in-process. The ecosystem to cover (IDS, firewalls, network controllers, SIEMs, ticketing) is far larger than any one project can write, so third parties will want to contribute plugins. Third-party code running inside a security tool would have access to the database, the personal-data vault and all secrets: an unacceptable supply-chain risk.

## Decision
- **Narrow plugin API, for everyone.** Plugins, including official in-process ones, interact with the core only through a `PluginContext` interface: submit events, read their own configuration and secrets, report health and heartbeats, log, and — for actuators — receive approved action requests and report results. Plugins never import the database layer, the vault or other plugins' configuration. A test enforces the import boundary.
- **Official plugins** stay in-process (entry points), reviewed and shipped with the core, as in ADR 0006.
- **Third-party plugins run out of process** (separate container or process) and talk to the core over a versioned network form of the same `PluginContext` API (HTTP/JSON), authenticated with a per-plugin token whose scopes cover only that plugin's role and sources. Planned after v0.1; the in-process API is designed so it can be exposed without change in semantics.
- **Until then**, third parties integrate through the generic webhook and MQTT collectors, which already need no code in the core.
- **Actuators from third parties** are allowed only out of process and only for actions declared in the closed action catalogue (ADR 0007); they never receive actions they did not declare.

## Consequences
- A compromised or buggy third-party plugin cannot read evidence, the vault or other plugins' secrets.
- The `PluginContext` boundary is a design constraint of the collector framework from the start.
- The plugin API becomes a public contract that needs versioning once exposed.

## Clarification (2026-11-26)
`PluginContext.pause(seconds)` is how a plugin waits between iterations of its background task. It returns `True` as soon as the app is stopping; the plugin then returns, so a stop never cuts an iteration mid-write. A task still running after the grace period (5 s) is cancelled, as before. The addition is backward compatible: a plugin that only sleeps is still stopped.

## Amendment: plugin state (2026-11-27)
A pull collector must remember how far it has read: the Microsoft 365 audit feed (ADR 0039) is read in time windows. Without a cursor, a restart either skips the events of the downtime or reads them again and counts them twice; the second would inflate bursts and correlation counts. Plugins had no storage, and must not reach the database (this ADR).

Decision:
- **`PluginContext.load_state()` and `save_state(state)`.** Each source has one small JSON document of its own, stored with the source (`source.plugin_state`), so it survives restarts and is part of backups.
- **Limits, checked by the core:**
  - at most 4 096 bytes of JSON;
  - no IP address anywhere in it. State is for cursors and timestamps, never for personal data;
  - anything else is refused with an error, and nothing is stored.
- **Opaque to the core:** the core never reads it, and it is not evidence. A plugin that loses or ignores its state must still behave safely. A missing cursor means reading a bounded window, never everything.
- The state of a retired source stays with the row, and a restored source finds it again.
