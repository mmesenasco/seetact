# ADR 0011 — Authentication and sessions

- Status: Accepted, amended by [ADR 0015](0015-token-scopes.md) and [ADR 0041](0041-live-display.md) (pairing endpoints for displays)
- Date: 2026-11-18
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

## Context
Teufelsberg holds sensitive security data and, later, can trigger actions. Even in observe-only v0.1 the UI and API must not be open. Target customers (SME, MSP) will soon ask for single sign-on and per-user roles.

## Decision
- **v0.1:** built-in local accounts. Passwords hashed with argon2id. Server-side sessions (session table, signed cookie, idle and absolute expiry, secure/HttpOnly/SameSite flags). CSRF protection on every state-changing request, including HTMX ones. Login attempts rate-limited and audited.
- **API:** bearer tokens, shown once at creation, stored hashed, with name, owner, last-used timestamp and revocation.
- **Ready for later, not built now:** the user model carries an external identity field and a role, so **OIDC single sign-on** and **role-based access** (e.g. admin / analyst / viewer, per site for MSPs) can be added without migrating user data. v0.1 has a single `admin` role.
- No anonymous endpoints except `/healthz` and `/readyz`, which expose no data.

## Consequences
- Secure by default without external dependencies (no identity provider required to start).
- Approval of actions (ADR 0007) will be attributable to an authenticated user.
- OIDC and RBAC are additive changes.
