# ADR 0049: HTTPS is a choice, not a default of the shipped files

- Status: Accepted (amends 0046, point 1)
- Date: 2026-12-05
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

## Context
ADR 0046 made the shipped compose and Swarm files start seetact with `server.tls.mode: self-signed`. On the reference installation the upgrade to 0.1.0-rc9 therefore changed the protocol under every tool that pushes to seetact. The old `http://` address answered nothing, and tools that did not trust the new certificate stopped sending. CrowdSec and OpenCanary went silent for two days, and OpenCanary did not start at all, because its startup message failed. Nothing in seetact said why. An upgrade must not change how tools reach seetact. Switching to HTTPS is a step a person takes knowing which tools must follow.

## Decision
1. **The shipped files start in HTTP.** The Swarm stack sets `TB_TLS` to `off` by default, and the compose files set `SEETACT_SERVER__TLS__MODE: "off"`. `self-signed` and `files` stay available, with the steps to turn them on in `docs/deploy/https.md`. The configuration model keeps `off` as its default. The Kubernetes manifests do not change.
2. **The cookie follows the protocol a person chose.** In the shipped files `auth.cookie_secure` is `false` (Swarm: `TB_COOKIE_SECURE`), so the UI works over plain HTTP on the LAN. When seetact serves HTTPS itself (`self-signed` or `files`), the session cookie is `Secure` whatever `cookie_secure` says. Behind an HTTPS reverse proxy, `cookie_secure: true` stays the operator's setting.
3. **Plain HTTP is never silent.** When the session cookie would not be `Secure`, Needs attention on the Overview says that passwords and sessions travel in clear on the network. It points to the two ways out: HTTPS from seetact, or a proxy plus `cookie_secure: true`.
4. **Changing the protocol is the operator's step.** The upgrade notes say how to go back to HTTP after rc9 and how to stay in HTTPS. The guide lists what changes for push sources: their URL and the certificate they must trust.

## Consequences
- An upgrade keeps the protocol the installation already uses, unless the operator set `TB_TLS` or the mode in their own files.
- A new installation from the shipped files is in plain HTTP until someone turns HTTPS on. The Overview says so for as long as it lasts.
- ADR 0046 still describes the HTTPS modes, the certificate, its fingerprint and its expiry. Only point 1 changes: it no longer says which mode the shipped files choose.
