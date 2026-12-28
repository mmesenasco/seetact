# ADR 0015 — API token scopes

- Status: Accepted, amended by [ADR 0041](0041-live-display.md) (display tokens get their own `display` scope)
- Date: 2026-11-18
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: ADR 0011

## Context
ADR 0011 introduces API tokens with full access. Unattended screens (SOC display mode, ADR 0013), integrations and future out-of-process plugins (ADR 0014) need narrower access. Adding scopes after tokens are in use would mean revoking and reissuing them.

## Decision
- Every API token carries an explicit list of **scopes** from v0.1. Initial scopes:
  - `read` — read level, confidence, history, events and source status; no settings, no secrets.
  - `admin` — everything `read` can do, plus configuration, users and tokens.
- Later scopes (added, never repurposed): e.g. `approve` for action approval (ADR 0007), `plugin:<id>` for out-of-process plugins (ADR 0014).
- **Display tokens** are `read` tokens bound to the display view; the display page authenticates with such a token and never with a user session, so an unattended screen cannot change anything.
- Inbound webhooks keep their own per-source secrets (ADR 0006); they are not API tokens.
- Each request is checked against the token's scopes; scope failures are audited.

## Consequences
- An always-on screen or an integration holds only the access it needs.
- Scope checks are part of every API endpoint from the first one, tested.
