# ADR 0066 — Security keys as a second factor

- Status: Accepted (amends 0063)
- Date: 2026-12-13
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Relates to: [ADR 0063](0063-second-factor-and-single-sign-on.md), [ADR 0065](0065-signals-about-seetact-itself.md), [ADR 0010](0010-licensing-and-dependencies.md)

## Context
The second factor of ADR 0063 is a code from an authenticator app. A code can be phished: a look-alike page asks for it and replays it within its 30 seconds. Against a stolen password, which is the attack after reconnaissance (ADR 0065, stage 2), a security key is the stronger measure: it answers only for the address it was registered with.

## Decision
1. **WebAuthn security keys** are a second factor next to the app, with `webauthn` (py_webauthn, BSD-3-Clause; it brings cbor2 MIT, pyasn1 and pyasn1-modules BSD-2-Clause, pyOpenSSL Apache-2.0, and needs cryptography 49 or later).
2. **Bound to `server.public_url`.** Its host is the relying party and its origin the only origin accepted. Without it there are no keys, and the pages say so.
3. **Only what is needed.** No attestation is asked for; seetact keeps the credential id, the public key, the counter and the name the person gave. User verification is preferred, not required. A counter that goes back is refused.
4. **Each ceremony's challenge** is kept on the server, in the session that asked for it, used once and valid two minutes. Answers are size-capped; the endpoints need the session's CSRF token; an API token cannot add or remove a key.
5. **At sign-in**, a person with a key is asked for it after the password; the app code and recovery codes still work. Failed answers count towards the sign-in limits and are audited like wrong codes.
6. **Requiring a key:** `auth.security_key_required` (`nobody`, `admins`, `everyone`; default `nobody`), in the configuration file only. For those people an app code is not enough; a person without a key adds one right after the password; **a recovery code still opens the account** when the key is lost; the last key cannot be removed until another is added.
7. **Removing and resetting.** A person removes their own keys from the profile; an admin's reset of the second factor removes them too. Both are audited and become `seetact.second_factor.removed` (ADR 0065). Adding a first key gives recovery codes when the person had none.
8. **Out of scope:** sign-in without a password (passkeys), which can come later on the same table; single sign-on, where the identity provider asks for its own factors.

## Consequences
- A phishing page cannot get past the second step for a person who uses a key.
- A deployment that sets `security_key_required` must set `server.public_url`, and each such person needs a key and somewhere to keep recovery codes.
- One more dependency and its four small dependencies to follow.
