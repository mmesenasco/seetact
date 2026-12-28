# ADR 0039 — Microsoft 365: audit collector with the least permission

- Status: Accepted
- Date: 2026-11-27
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Relates to: [ADR 0002](0002-product-scope-and-v0.1.md), [ADR 0013](0013-product-boundaries.md), [ADR 0014](0014-plugin-api-boundary.md), [ADR 0023](0023-third-party-data-and-byo-key.md), [ADR 0034](0034-resolvable-identities.md)

## Context
Microsoft 365 and Entra ID are where a small company's credentials and mail live. Credential theft and business email compromise (a stolen mailbox, then a forwarding rule) are among the most frequent attacks on SMEs, and the shipped rule `corr.privilege_change_after_risky_signin` has waited for this source since v0.1.

Microsoft offers several APIs, and the customer's licence decides which ones work:
- **Microsoft Graph sign-in logs** need a Microsoft Entra ID P1 or P2 licence. Many small companies have Microsoft 365 Business Basic or Standard, which include neither.
- **Microsoft Graph risk detections** need P1 or P2, and only P2 shows the risk level and details.
- **Microsoft Graph security alerts** (`alerts_v2`) need Defender, for example Defender for Business in Business Premium.
- **The Office 365 Management Activity API** returns the unified audit log for Entra ID and Exchange with every licence, provided unified audit logging is on. It needs one application permission, `ActivityFeed.Read`.

The audit log is a raw activity log: every sign-in, every mailbox and file operation. Taking it whole would make Teufelsberg a log platform, which ADR 0013 rules out.

## Decision
1. **A base collector that works with every licence.**
   - The `m365` plugin pulls the Office 365 Management Activity API with **one application permission, `ActivityFeed.Read`** (Office 365 Management APIs), granted with admin consent.
   - It subscribes to two content types only: `Audit.AzureActiveDirectory` and `Audit.Exchange`.
2. **An allow-list of operations, not the log (ADR 0013).**
   - The collector keeps only the operations that a rule or the level uses:
     - sign-ins, successful and failed;
     - inbox rules and mailbox forwarding;
     - admin roles assigned;
     - users and app consents added;
     - MFA methods changed or disabled.
   - Every other record is dropped in the collector before ingestion, counted as filtered, and never stored. Adding an operation is a code change with tests, not a configuration option.
3. **Optional modules stay in the backlog.** Each adds its own permission and states the licence it needs:
   - Graph sign-in logs with risk (`AuditLog.Read.All`, Entra ID P1 or P2);
   - risk detections (`IdentityRiskEvent.Read.All`, P1 limited, P2 full);
   - Defender alerts (`SecurityAlert.Read.All`).

   When they come, the source page shows which modules are active and why one is not (for example "sign-in risk not available: needs Entra ID P1"), so a missing licence never reads as a quiet tenant.
4. **Never requested:**
   - mail content (`Mail.Read`), mailbox settings and the full directory;
   - `ActivityFeed.ReadDlp`, which carries sensitive data;
   - any write permission.

   Response actions (disable an account, revoke sessions) will need a separate, explicit consent, after v0.1 (ADR 0002).
5. **Starting the feed subscription is accepted under ADR 0002.** The Management Activity API delivers content only to an application that has started a subscription for a content type (`POST /subscriptions/start`). This changes no setting of the tenant, its users or its data: it only tells Microsoft to prepare audit content for our own application. ADR 0002's "no write actions on external systems" means actions that change the customer's systems, so this call is allowed. The collector starts the two subscriptions itself and reports their state.
6. **The customer's own app registration.**
   - The customer registers an application in their tenant, guided by the source's setup page: one application, one permission, admin consent.
   - It authenticates with the client-credentials flow. A **certificate** is recommended, and a client secret is accepted. Either is read from a secret file, never from the configuration (`docs/development.md`).
   - The tenant id and application id are ordinary configuration.
   - A multi-tenant application for MSPs is a later decision.
7. **Accounts are identities (ADR 0034).**
   - The user principal name of a sign-in, a rule's mailbox or a role's member goes to `EventIn.identity` (`upn`), so the response can act on the account and every `read` token never sees it.
   - An attempted name in a failed sign-in for an account that may not exist goes to `EventIn.personal`.
   - Client addresses are the `actor`.

## Consequences
- Business email compromise and credential attacks on Microsoft 365 become visible for every SME, whatever its licence.
- Teufelsberg holds credentials for the customer's tenant: read-only, one permission, revocable by the customer at any time by removing the application. The setup page says so.
- The Management Activity API delivers content with a delay, so events reach the level later than with a push source. The collector records the delay it observes, so the time base stays honest.
- Risk signals (`attributes.risk`) arrive only with the optional modules. Until then, `corr.privilege_change_after_risky_signin` stays waiting on the rules page, and the base collector's own rules use sign-in outcomes and mailbox changes.
