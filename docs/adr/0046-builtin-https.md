# ADR 0046 — HTTPS served by seetact itself

- Status: Accepted; point 1 amended by [ADR 0049](0049-https-is-a-choice.md)
- Date: 2026-12-01
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

## Context
The session cookie is `Secure` (ADR 0011), so the UI works only over HTTPS. seetact served plain HTTP, so an installation without a reverse proxy had two choices. It could use the UI from localhost only. Or it could turn the protection off (`auth.cookie_secure: false`), which sends passwords and sessions in clear over the LAN. A small company that installs seetact on one machine often has no proxy. The compose file shipped the second choice, with a comment saying "localhost only".

## Decision
1. **`server.tls.mode`** with three values:
   - `off`: plain HTTP, for a reverse proxy or an ingress that serves HTTPS. It stays the default of the configuration model, so existing installations do not change until they choose.
   - `self-signed`: seetact makes a certificate at first start.
   - `files`: the operator's certificate and key.

   The shipped compose and Swarm files set `self-signed`, the Swarm one through the variable `TB_TLS`. The Kubernetes manifests keep `off`, because an ingress serves HTTPS there. *Amended by ADR 0049: the shipped files start in `off`, and HTTPS is the operator's choice.*
2. **The self-signed certificate:**
   - **The key:** ECDSA P-256, in the data directory (`tls/`, directory `0700`, key `0600`). It never leaves that directory.
   - **The certificate** covers `localhost`, `127.0.0.1`, the host of `server.public_url` and `server.tls.hostnames`. It is not a CA, so a tool that trusts the file trusts this certificate only.
   - **Lifetime:** 398 days. It is made again at start when fewer than 30 days remain, when the names changed, or when the files are damaged.
3. **Checking it.** Browsers warn about a self-signed certificate, so seetact gives a person what to compare. The SHA-256 fingerprint is:
   - in the start-up log;
   - on the sign-in page;
   - in `GET /api/v1/status`;
   - in `seetact tls show`.

   Tools that send to seetact get the certificate from the source's setup page (`GET /api/v1/tls/certificate`, scope `read`) or from `seetact tls show --pem`.
4. **Your own files** are checked at start: the key matches the certificate, and the certificate is in force. Otherwise the service stops with one line.
5. **HSTS** only with `files`, and only on request (`server.tls.hsts`). With a self-signed certificate it would stop browsers from accepting the certificate at all, so the configuration refuses it there.
6. **Expiry is never silent:** the Overview warns 14 days before the certificate expires, in both modes.
7. **No ACME for now.** Let's Encrypt needs a public name and an inbound port 80, which is rare for an internal security tool, and a new dependency. A reverse proxy covers that case.

## Consequences
- An installation without a proxy is encrypted from its first start, and the compose file no longer turns the cookie protection off.
- Tools that push to seetact must trust the certificate, or skip the check for that connection. Their setup pages say so and offer the file.
- A Swarm installation that reaches seetact through a proxy over HTTP must set `TB_TLS=off` before it upgrades. The upgrade notes say so.
- The image's health check tries HTTPS, then HTTP.
- No new dependency: `cryptography` was already one (ADR 0020).
