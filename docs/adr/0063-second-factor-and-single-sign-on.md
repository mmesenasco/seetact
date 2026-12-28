# ADR 0063 — Second factor and single sign-on

- Status: Accepted
- Date: 2026-12-10
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: [ADR 0011](0011-authentication.md)
- Relates to: [ADR 0010](0010-licensing-and-dependencies.md), [ADR 0020](0020-runtime-managed-sources-and-credentials.md), [ADR 0033](0033-ai-provider-clients.md), [ADR 0062](0062-roles-and-site-access.md)

## Context
A password alone guards seetact today. An instance that sees an organisation's security events, and will later approve actions (ADR 0007), needs a second factor for at least its administrators. SMEs that use Microsoft 365 or Google Workspace, and MSPs with Keycloak or Authentik, want people to sign in with the accounts they already manage, and to lose access when they leave. ADR 0011 kept an external identity field on users for this.

## Decision
1. **Second factor with an authenticator app (TOTP, RFC 6238).**
   - A person enrols from their profile with the code shown as text and as a QR image, and confirms with a first code.
   - They receive ten single-use recovery codes, stored hashed.
   - The TOTP secret is encrypted in the vault (ADR 0020) and never shown again.
   - Codes are checked with a window of ±1 step and are never accepted twice.
   - Failed attempts count towards the login rate limit.
   - An instance setting makes it **required for admins**, or for everyone. A person who must have it and does not is sent to enrol after the password and can do nothing else.
   - An admin of all sites can reset another person's second factor (audited).
   - The algorithm is a few lines over the standard library: no dependency.
2. **Single sign-on with OpenID Connect.**
   - Authorization code flow with PKCE, from the provider's discovery document. One provider per instance in this step.
   - The ID token is verified with `cryptography`, already a dependency (signature from the provider's published keys, issuer, audience, expiry, nonce).
   - A small client of our own, as for the AI providers (ADR 0033): no new dependency.
   - The client secret is a credential in the vault, set from Settings or from a secret file.
3. **Who signs in.**
   - A person signed in with SSO is matched by the provider's subject (`sub`), kept as the user's external identity.
   - New people are not created by default. Optionally they are, when a group claim maps to a role: a mapping from provider groups to roles and sites (ADR 0062).
   - Groups and roles are read again at each sign-in, so a person removed from a group loses that access at the next sign-in. Sessions are capped at the configured absolute lifetime.
   - The second factor is the provider's business for SSO sign-ins.
4. **Local sign-in can be turned off** once SSO works, except for **break-glass** accounts an admin of all sites marks as such. Break-glass accounts must have a second factor and every use is flagged in *Needs attention*.
5. **API tokens are unchanged:** they authenticate on their own and never through SSO. Turning a person off at the provider does not revoke their tokens. The users page says so and disabling the person in seetact revokes them (ADR 0062, point 6).

## Consequences
- Profile page: password (local accounts), second factor, recovery codes, active sessions, personal tokens.
- Settings → Users shows how each person signs in, whether they have a second factor, and when they last signed in.
- QR images with **segno** (BSD-3-Clause, pure Python, no dependencies of its own), as SVG in the page; the text form always works.
- Tests use a fake identity provider with its own keys, never a real one.

## Implementation note (2026-12-11)
- **Point 1 is in place.** Enrolment from the profile, the code at sign-in, recovery codes, `auth.second_factor_required` (`nobody`, `admins`, `everyone`) in the configuration file, and an admin's reset from Settings → Users.
- **What "admins" means.** It is anyone with an administrator role on any site (ADR 0062).
- **Sign-in stages.** A half-way sign-in is a session with a stage (`code` or `enrol`) that opens no page and ends after 10 minutes. The signed-in session that follows gets a new ID.
- **Points 2 and 3 are in place.** OpenID Connect from Settings, Access or from `auth.oidc` in the configuration file.
  - The client secret is sealed under a vault-derived key.
  - **People link their own account from their profile**, never by email or user name.
  - People added from groups have their roles read again at every sign-in.
  - The session cookie is SameSite=Strict, so the answer from the provider ends on a page of seetact that moves on by itself; that request carries the cookie.
- **Point 4 is in place.**
  - Sign-in with a password is on by default (`auth.local_sign_in`, or the switch on Settings, Access).
  - Emergency accounts are limited to admins of all sites. Someone else who gives their right password gets the same answer as for a wrong one.
  - Password sessions end at once when it is turned off; sessions record how they were opened.
  - It can be turned off only with working single sign-on and a usable emergency account, and the last one cannot be taken away while it is off.
  - `seetact access local-sign-in on` is the way back from the host.

## Amended
- 2026-12-13, [ADR 0066](0066-security-keys.md): security keys (WebAuthn) as a second factor next to the app, and `auth.security_key_required`.
