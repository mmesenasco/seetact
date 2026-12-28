# ADR 0007 — Actions, policy and approval

- Status: Accepted, amended by [ADR 0048](0048-bounded-ai-autonomy.md) (bounded AI autonomy), amended by [ADR 0028](0028-business-grade-outputs.md) (approval channels), amended by [ADR 0072](0072-response-actions-and-actuators.md) (the catalogue; internal hosts as targets of isolation)
- Date: 2026-11-18
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

## Context
Automated remediation is valuable and dangerous. A wrong action can lock users out or take services down; AI-proposed actions add prompt-injection risk.

## Decision
**Action declaration** (by the actuator): ID, parameter schema, risk (low/medium/high), reversibility and undo method, default TTL, blast radius (single IP / service / site).

**Lifecycle:** proposed → approved | rejected | expired → executing → succeeded | failed → reverted (at TTL or manually). Every transition is written to an append-only audit log with its author: rule ID, AI role + model + rationale, or human user.

**Who proposes:** deterministic rules and AI roles. Initially, **AI proposals always require human approval**, at any level. Amended by [ADR 0048](0048-bounded-ai-autonomy.md): a site may enable, as an experimental feature, autonomous AI actions inside an envelope a person set in advance.

**Policy:** a matrix *alert level × action risk* → `suggest` | `require_approval` | `auto`. Default is `suggest` everywhere. `auto` is opt-in and only for low-risk, reversible, TTL-bound actions.

**Guardrails (always on):** protected allowlist (own IPs, LAN, admin IPs) that no action can target; rate limit on automatic actions; dry-run mode; global kill switch; idempotent execution.

**Approval channels:** web UI and HTTP API. Home Assistant actionable notifications and Telegram come later, built on the same API.

**Out of scope for now:** multi-step playbooks.

## Consequences
- Every action is attributable and reversible by default, which is also incident-handling evidence (ADR 0008).
- The first actuator (CrowdSec decision with TTL) fits the low-risk, reversible profile.

## Amendment (2026-12-14): the catalogue and internal targets
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

[ADR 0072](0072-response-actions-and-actuators.md) names the actions (catalogue v1) and how a model's choice of target becomes a value. The protected allowlist no longer covers the whole LAN for one action: `quarantine_host` may target an internal host that is in the site's inventory, not marked critical and not in an OT zone, always with a person's approval. Every other action still refuses internal targets.
