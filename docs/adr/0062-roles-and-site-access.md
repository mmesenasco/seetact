# ADR 0062 — Roles and per-site access

- Status: Accepted
- Date: 2026-12-10
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: [ADR 0011](0011-authentication.md) (one `admin` role), [ADR 0015](0015-token-scopes.md) (scopes)
- Relates to: [ADR 0004](0004-deployment-targets.md), [ADR 0008](0008-soc-roles-and-eu-alignment.md), [ADR 0012](0012-evidence-integrity-and-personal-data.md), [ADR 0034](0034-resolvable-identities.md), [ADR 0041](0041-live-display.md)

## Context
seetact has one role: every person is an administrator, created from the command line. An SME wants the person on call to dismiss events and ask for a triage without touching sources or keys, and a manager who only looks. An MSP runs one instance for several customers, one site each, and must keep each customer's people inside their own site. ADR 0011 left the user model ready for roles and single sign-on, and ADR 0015 for added scopes. Resolving personal data (ADR 0034) is today part of `admin`, while it is a matter of need to know, not of rank.

## Decision
1. **Three roles.**
   - **Viewer** reads: the level, events, episodes, history, the inventory, the sources' state, the AI's answers.
   - **Analyst** reads and works on what happened:
     - dismisses and expects events;
     - adds and removes exceptions;
     - asks for a triage or an investigation;
     - sets a device's criticality.
   - **Admin** does everything, including sources, the inventory, notifications, displays, retention, AI connections, users and tokens.
2. **A role per site.** A person has a role on **all sites** or on named sites, at most one role per site. The effective role on a site is the higher of the two. Everything a person sees and does is limited to their sites:
   - lists, counts and searches filter by site;
   - a page or API call about another site answers 404, never 403, so the other site's existence is not revealed.
3. **Instance-wide settings** belong to an admin of all sites:
   - users;
   - AI connections and roles;
   - retention;
   - the vault key;
   - backups;
   - TLS.

   An admin of one site manages that site's sources, inventory, exceptions, notifications and displays.
4. **Personal data is a separate grant.** **Identity** is given per person, apart from the role. It lets that person see resolved account names (ADR 0034), the addresses behind the AI's aliases and personal data in exports, on their sites. Every resolution stays audited. An admin of all sites can grant it; nobody gets it by default except the first administrator.
5. **Scopes follow the roles** (added, never repurposed: ADR 0015):
   - `read` (viewer);
   - `operate`, new (analyst's work);
   - `admin`;
   - `identity`;
   - `display` (unchanged).

   Each endpoint declares the scope it needs, as today; the endpoints for an analyst's work move from `admin` to `operate`.
6. **Tokens never exceed their owner.** A token keeps its scopes and may be limited to sites. At each request its effective access is the intersection with what its owner can do now, so a person demoted, limited to fewer sites or disabled takes their tokens with them.
7. **Display tokens** stay bound to one site (ADR 0041) and to `display`; a person can pair a display only for a site they administer.
8. **Audit.** Creating, disabling and erasing a person, changes of role, sites and identity, and password resets are audit entries. The person's login is a vault token in the evidence (ADR 0012).
9. **Migration.** Existing users become admins of all sites with identity, which is what they can do today. Existing tokens keep their scopes. `admin` tokens gain `operate`, so nothing they did before is refused.

## Consequences
- Every query that lists or counts gets the person's sites. A test walks every route with a viewer, an analyst and a one-site admin and checks scope and site filtering, so a new endpoint cannot forget it.
- The live display, reports, digests and notifications already work per site; notification channels and digests of one site are managed by that site's admins.
- Second factor and single sign-on are decided in ADR 0063; they add ways to prove who a person is, not new rights.

## Implementation note (2026-12-10)
In place:
- the three roles on all sites;
- identity as a per-person grant;
- the `operate` scope, with an analyst's endpoints moved to it;
- tokens capped by their owner;
- the migration;
- the command line (`seetact user create|set`);
- roles per site and the filtering by site (point 2), with a test that walks every route as a viewer, an analyst and an admin of one site;
- Settings → Users (`/api/v1/users`) for an admin of all sites, and a profile for everyone (`/profile`, `/api/v1/me`) with their password, other sessions and own API tokens (`/api/v1/tokens` lists one's own; `?all=1` every person's for an admin of all sites);
- the one-site admin (point 3). An `admin` endpoint is for an admin of all sites unless it declares `require_scope("admin", any_site=True)` and checks the site itself. Besides the list in point 3, a site's own settings (name, address, contacts, domains, public addresses) are its admin's: they describe only that site.

Limiting a token to some of its owner's sites (point 6) is in place too (2026-12-12): `api_token.site_ids`, null for all of the owner's sites (every token made before). A limited token holds, on each of its sites, what its owner holds there now, the owner's all-sites role included, and nothing on all sites: an admin's token limited to one site is that site's admin and no instance admin. A site the owner loses leaves the token; one with no site left has no scope and is refused everywhere. Set through `POST /api/v1/tokens` (`sites`), the profile page and `seetact token create --site`; the audit entry lists the sites.


The test that every route declares a scope walked `app.routes`. With FastAPI 0.16x that finds no route inside included routers, so the test had been passing on nothing. It now walks the whole API (`auth.scopes.api_routes`) and checks that it sees it.
