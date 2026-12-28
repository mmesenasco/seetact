# People and roles

Who can do what in seetact (ADR 0062). Second factor and single sign-on are in ADR 0063.

## Roles
| Role | Can |
|---|---|
| **Viewer** | read: the level, events and episodes, history, the inventory, the sources' state, the AI's answers |
| **Analyst** | what a viewer can, plus work on what happened: dismiss or expect an event, add and remove exceptions, acknowledge the level or declare an incident, ask for a triage or an investigation, set a device's criticality |
| **Admin** | everything: sources, inventory, notifications, displays, retention, AI connections, people and tokens |

**Identity** is granted per person, apart from the role. It is needed to see personal data in clear: the accounts identity sources name (ADR 0034) and personal data in exports. Every resolution is in the audit trail. The first administrator has it; people created later get it only when asked.

## Sites
A person has a role on **all sites**, a role on **named sites**, or both, with at most one role per site. On each site the higher of the two counts: a viewer of all sites who is an analyst of `north` works on `north` and reads the rest.

Everything a person sees is limited to their sites:
- lists, counts and searches only hold their sites' records;
- the site menus only offer their sites;
- a page or API call about another site, or about a record of another site, answers **404**, as if it did not exist. On a site they read, an action their role there does not allow answers 403.

Figures of the whole instance are for readers of all sites:
- the evidence chains in `/api/v1/status`;
- `/metrics`;
- notification channels that serve none of the person's sites.

An **admin of one site** manages that site (ADR 0062, point 3):
- its sources, with their tokens, credentials and keys;
- its devices and products;
- its exceptions;
- its displays;
- the notification channels that serve only sites they administer;
- the site's name, address, contacts, domains and public addresses.

Instance-wide settings belong to an admin of all sites:
- people and API tokens;
- AI connections and roles;
- retention;
- the vault key and backups;
- TLS;
- the digest schedule;
- channels for every site;
- reports with addresses.

**Identity** applies on the person's sites.

## Scopes
Each page and API call declares the scope it needs:
- `read` (viewer);
- `operate` (an analyst's work);
- `admin`;
- `identity`;
- `display`.

`admin` includes `operate`, which includes `read`; nothing includes `identity`. A page's scope is checked against what the person holds on at least one site; then the page checks the site it is about. An `admin` page or call is for an admin of all sites unless it is about one site's settings, as listed above. An API token lists its scopes. At each request it gets at most what its owner can do then, on the owner's sites, so a person moved to a lower role, to fewer sites, or disabled, takes their tokens with them. Nobody can create a token with a scope they do not hold. A token can also be limited to some of its owner's sites: then what the owner holds on all sites applies on those sites only, so an admin's token limited to one site is an admin of that site (its sources, inventory, notifications and displays) and reaches no instance setting, user or other site. A site the owner loses leaves the token too; a token limited to sites that are all gone can do nothing. Without a limit, a token follows its owner's sites, including ones they get later.

## Settings → Users
An admin of all sites manages people at `/settings/users` (API: `/api/v1/users`, scope `admin`).
- **Add a person.** Choose a login and the password, which the admin tells the person by a channel other than their email. Then give at least one role: on every site, on some sites, or both, and decide whether they may see account names (identity).
- **A person's page.** It changes the roles and the identity grant, and sets a new password, which signs the person out everywhere. It also offers:
  - **Disable.** The person is signed out at once, cannot sign in, and their API tokens stop working until they are enabled again.
  - **Erase.** For someone who left: confirm by typing the login (the same as `seetact user erase`).
- Nobody disables or erases themselves, and the last active admin of all sites stays one.
- Each change is an audit entry: `user.created`, `user.changed` (with what changed), `user.password_set` (without the value). The login is recorded only as a vault token.

## Your profile
Everyone signed in has a profile at `/profile`, linked at the top right (API: `/api/v1/me`).
- **Roles.** It shows your roles, which only an admin of all sites changes.
- **Password.** You can change your password by giving the current one first. Your other sessions end; this one stays. Five wrong current passwords in one session sign you out.
- **Sessions.** You can sign out everywhere else.
- **API tokens.** You can make and revoke your own tokens, with at most the permissions you hold. A token works only on your sites and stops working if your role is lowered or you are disabled. With more than one site, *Only these sites* limits it to some of them; none ticked means all of yours. It is shown once.
  - Through the API, `POST /api/v1/tokens` takes `sites: ["north"]` for the same limit (a site that is not yours answers 404); the token's `sites` is the list, or `null` for all. On the command line, `seetact token create … --site north` (repeat for more); `token list` shows them.
  - Through the API, `GET /api/v1/tokens` lists your own tokens. `?all=1` lists everyone's, with the owner, for an admin of all sites, who may also revoke any token.
  - A token cannot change the password or end sessions.
- Audit entries: `user.password_changed` (without the value), `user.sessions_ended`, `token.created` (with its scopes and sites), `token.revoked`.

## Second factor
A person can add a code from an authenticator app (TOTP, RFC 6238) to their sign-in, from their profile (ADR 0063).
- **Setting it up.** Scan the QR image, or type the key, then confirm with the first code. You then get ten recovery codes, shown once; each works once instead of a code from the app.
- **Signing in.** After the password, seetact asks for the code. Until it is given, no page opens, and the half-way sign-in ends after 10 minutes. A code works once and only within 30 seconds either side of now. Wrong codes count towards the same limits as wrong passwords.
- **Requiring it.** `auth.second_factor_required` in the configuration sets who must use one:
  - `nobody` (the default);
  - `admins` (anyone with an administrator role on any site);
  - `everyone`.

  A person who must use one and has none sets it up right after the password. They then cannot turn it off, only renew their recovery codes.
- **A lost phone.** An admin of all sites turns the person's second factor off from their page in Settings → Users (`DELETE /api/v1/users/{id}/second-factor`).
- **Storage.**
  - The secret is sealed with a key derived from the vault key, and `seetact vault rotate-key` seals it again.
  - Recovery codes are stored hashed.
- **Audit entries.** None of them holds the secret or a code:
  - `user.second_factor_enabled`, `user.second_factor_removed` and `user.second_factor_reset`;
  - `user.recovery_codes_renewed`;
  - `auth.second_factor_failed`;
  - `auth.login` with how the second step was made.
- **API tokens are not affected** (ADR 0063, point 5).

## Security keys
A security key (FIDO2/WebAuthn: a USB, NFC or built-in key you touch) can be the second step instead of, or as well as, the app (ADR 0066). It cannot be phished: a key answers only for seetact's own address.
- **Needs `server.public_url`.** The key is bound to that address; without it the profile says so and no key can be added.
- **Adding one.** Profile → Security keys → *Add a security key*, with a name, then touch the key. Add a second one and keep it somewhere safe. If you had no second factor yet, you get ten recovery codes, shown once.
- **Signing in.** After the password, *Use my security key*, then touch it. A code from the app or a recovery code is still accepted, unless a key is required for you.
- **Requiring it.** `auth.security_key_required` (`nobody`, `admins`, `everyone`; the default is `nobody`). For those people an app code is not enough: they add a key right after the password if they have none, and a **recovery code** still opens the account when the key is lost. The last key of a person who needs one cannot be removed until another is added.
- **What is kept.** The key's credential id, its public key and its counter; no attestation, nothing about the device. A counter that goes back (a cloned key) is refused.
- **An admin's reset** of the second factor (Settings → Users) removes the keys too.
- **Audit entries:** `user.security_key_added`, `user.security_key_removed`, `user.security_key_reset`; removing one is also an event about seetact itself (`seetact.second_factor.removed`).
- **Single sign-on** is not affected: the identity provider asks for its own factors.

## Single sign-on
People can sign in with the accounts the organisation already manages, through OpenID Connect: Microsoft Entra ID, Google Workspace, Keycloak, Authentik and others (ADR 0063).

**Setting the provider**
- An admin of all sites sets it in **Settings → Access** (API: `/api/v1/settings/access`):
  - the issuer, the client ID and the client secret, which is write-only and sealed under the vault key;
  - the text of the sign-in button;
  - optionally, roles by group.
- **Test** reads the provider's discovery document without sending the secret.
- At the provider, register seetact as a web application with the redirect address the page shows. It is `server.public_url` (or the address you opened) followed by `/login/oidc/callback`.
- The provider can also be set in the configuration file under `auth.oidc` (see `config.example.yaml`), with the secret from `SEETACT_AUTH__OIDC__CLIENT_SECRET_FILE`. The page then shows it read-only.

**Who signs in**
- A person is recognised by the provider's subject (`sub`), never by email or user name.
- People already in seetact **link their own account** once, from their profile: they sign in at the provider while signed in to seetact. Someone who is not linked is refused.
- With "Add a person at their first sign-in", the provider can bring new people whose groups give a role. Each rule is a group, `=`, then `viewer`, `analyst` or `admin`, optionally with `@ site`.
- The roles of people added this way follow their groups again at every sign-in, so someone removed from a group loses that access at their next sign-in. People who linked an existing account keep the roles an admin gave them.

**What else applies**
- The provider handles the second factor for these sign-ins.
- A person disabled in seetact stays out.
- API tokens never sign in through the provider: turning a person off at the provider leaves their tokens working until they are disabled here.

**Audit entries:** `sso.changed` (field names only), `sso.removed`, `user.sso_linked`, `user.sso_unlinked`, `auth.login` with `via: sso`, and `auth.sso_failed` with a reason code.

## Turning sign-in with a password off
Sign-in with a password is **on by default**: nothing changes for anyone until an admin of all sites turns it off in **Settings → Access** (`PUT /api/v1/settings/access/local-sign-in`), or sets `auth.local_sign_in: false` in the configuration file (ADR 0063, point 4).

**When it is off**
- People sign in with single sign-on.
- Only **emergency accounts** (break-glass) still sign in with a password, always followed by a second factor. The sign-in page offers them an "Emergency sign-in" link.
- Anyone else gets "Invalid login or password", even with the right password, so a guess is never confirmed.
- Each use of an emergency account is audited (`auth.break_glass_used`) and shown in *Needs attention* to the admins of all sites, until one marks it reviewed on the person's page.

**Emergency accounts**
- An admin of all sites marks them on the person's page in Settings → Users, or with `seetact user set --login X --break-glass on`.
- An emergency account is an admin of all sites with a password in seetact, and sets up a second factor at its next sign-in if it has none.

**Safeguards**
- It can be turned off only when single sign-on is set up and answers the test, and at least one emergency account can get in: active, with a password and a second factor.
- Turning it off ends every password session except the emergency accounts'. Single sign-on sessions stay.
- While it is off, seetact refuses whatever would take away the last usable emergency account:
  - unmarking it, demoting it, disabling or erasing it;
  - resetting its second factor;
  - removing single sign-on.
- If single sign-on and the emergency accounts are both lost, `seetact access local-sign-in on` on the host turns it back on. The sign-in page reads it at once.

## From the command line
```bash
seetact user list                                          # login, roles, identity, state
seetact user create --login ana --role analyst [--site north] [--identity] [--password-file F]
seetact user set --login ana --role viewer|analyst|admin|none [--site north]
seetact user set --login ana --identity on|off
seetact user set --login ana --break-glass on|off         # an emergency account (admins of all sites)
seetact access local-sign-in on                           # the way back in from the host
seetact user erase --login ana                             # a person who left (ADR 0012)
seetact create-admin --login root                          # an admin with identity
seetact decoy account --login backup-admin                 # a decoy: any sign-in is reported
```
Without `--site`, `--role` is the role on all sites; with it, the role on that site. `none` takes a role away. The last active admin of all sites cannot be moved to another role or erased. Creating a person and changing a role, a site role or the identity grant are audit entries (`user.created`, `user.changed`), with the login as a vault token.

A **decoy account** (ADR 0065, `docs/hardening.md`) has no password and no role and cannot be given one; any attempt to sign in with it is reported and raises the level. It is marked on the Users page and in `seetact user list`; erase it to retire it.

## Upgrading
People who existed before roles were admins who could resolve personal data, and they keep both. API tokens with `admin` get `identity` listed, so they can still do what they did. A Users page in Settings and a profile page come next.
