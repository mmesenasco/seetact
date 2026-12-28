# ADR 0068 — Vault values sealed at rest

- Status: Accepted (amends 0012)
- Date: 2026-12-13
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Relates to: [ADR 0012](0012-evidence-integrity-and-personal-data.md), [ADR 0020](0020-runtime-managed-sources-and-credentials.md), [ADR 0065](0065-signals-about-seetact-itself.md)

## Context
ADR 0012 keeps personal data out of evidence: evidence holds tokens, and the vault (`personal_data`) maps each token to its value. Until now the vault held its values in clear. The vault key protected only the lookup index (an HMAC) and the keys derived from it, which seal credentials, AI keys, second-factor secrets and channel secrets.

So anyone with a copy of the database read every address, username, account and staff note the evidence refers to: a stolen disk, a PostgreSQL dump or a backup. Keeping the vault key apart from the database, as the deployments do, did not help, and the planned split of the vault key (ADR 0069) would not have protected them either.

## Decision
1. **Every vault value is sealed** with AES-GCM under a key derived from the vault key with HKDF (`teufelsberg/vault-values/1`). It is bound to its row: the token and the kind are the associated data. A value copied into another row does not open there.
2. **Finding a value does not open it.** The HMAC lookup index is unchanged: the same value keeps its token, and erasure works as before (the value is nulled, the token stays).
3. **Values written in clear before** are sealed at seetact's next start, after the key check, in batches. A `sealed` column says which rows hold a sealed value. A migration has no key, so it cannot seal them itself.
4. **Key rotation** (`vault rotate-key`) opens each value with the old key and seals it again with the new one.
5. **A lost key** (`vault adopt-key`, after a restore under another key) cannot open the values sealed with the lost key. They are **erased**, like a value past its retention: the tokens and the evidence do not change, and the audit entry counts them. Before this ADR they were re-indexed from the clear value.
6. **Unchanged:** operational tables (`event`, `signal`, raw bodies) still hold personal data in clear for their short retention (ADR 0012). The engine and the pages need the real values, and these tables are deleted, never kept.

## Consequences
- A copy of the database without the vault key no longer reveals the personal data the evidence refers to. It still reveals the operational data of the last days (`events_days`, `raw_days`).
- Losing the vault key now loses the vault's values, as it already lost the credentials. Back up the key apart from the database.
- Reading a value costs one decryption: negligible next to the database read.
