# ADR 0034 — Resolvable identities for identity sources

- Status: Accepted
- Date: 2026-11-25
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: [ADR 0012](0012-evidence-integrity-and-personal-data.md), [ADR 0014](0014-plugin-api-boundary.md), [ADR 0015](0015-token-scopes.md)

## Context
Plugins hand the core usernames through `EventIn.personal`. The core stores a keyed pseudonym (`<name>_pseudonym`), never the value, and nobody can turn it back into a name. That is right for an attempted username on a honeypot or a firewall: it groups attempts, and the name itself is noise, often guesses.

Identity sources are different. When Microsoft 365 reports a risky sign-in or a new inbox forwarding rule, the account **is** the finding: whoever responds must know which mailbox to lock. A one-way pseudonym makes the event useless, and a clear value in the events table would put account names next to every alert, readable by every `read` token, including unattended display screens (ADR 0015).

The vault already stores personal values behind random tokens, erases them at the end of retention and resolves them for display (ADR 0012).

## Decision
- **A second field for plugins:** `EventIn.identity: dict[str, str]`, at most four entries with snake_case names, the same limits as `personal`. It is meant for accounts that the response acts on: `account`, `upn`, `mailbox`. `personal` keeps its meaning: values that only need grouping.
- **The core tokenizes identities in the vault**, kind `account`, scoped to the site. The event stores `attributes["<name>_ref"]`, a vault token, and never the value. The same value yields the same token while it is retained, so correlation can group by account without resolving it.
- **Resolution is a privilege.** A new scope, **`identity`**, is needed to see resolved values in the API (added, never repurposed: ADR 0015).
  - Signed-in users with the admin role hold it implicitly.
  - Display tokens never do.
  - Without it, the API and the UI show the token and a "hidden" marker.
- **Every resolution is audited**: who, which event, when. The audit holds the event id and the token, never the value. Exports (`teufelsberg export`) include values only with `--include-personal-data`, as they already do for actors.
- **Retention:** identity values are erased with the other personal data of the event's site (ADR 0012). After erasure the token resolves to nothing and the UI shows "erased".
- **Evidence** keeps tokens only, as today.
- **Plugins never see the vault** (ADR 0014): they fill `identity`, the core does the rest.

## Consequences
- Microsoft 365, and later Google Workspace and Keycloak/Authentik, can name the affected account without putting account names in clear in the events table.
- One vault lookup per identity at ingest. Repeated values hit the existing lookup hash, so the cost stays small.
- The `identity` scope and its audit add a little UI work: a "show account" action on events from identity sources.
- **Open point:** firewall and VPN plugins (FortiGate, OPNsense) keep usernames in `personal` for now. Moving VPN logins to `identity` would let the operator see which VPN account is under attack, at the price of more personal data in scope. To be decided with the first customer feedback; the change is a one-line move per plugin.
