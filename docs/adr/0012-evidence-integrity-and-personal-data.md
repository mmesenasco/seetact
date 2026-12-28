# ADR 0012 — Evidence integrity and personal data

- Status: Accepted
- Date: 2026-11-18
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

## Context
Audit entries and level/confidence changes are evidence of incident handling (ADR 0008): their value depends on being demonstrably unaltered. They also reference personal data (IP addresses, usernames), which GDPR storage limitation forbids keeping identifiable indefinitely. Rewriting evidence rows to pseudonymize them would undermine their integrity; keeping clear values forever would breach storage limitation.

## Decision
- **Separate operational data from evidence.** Operational tables (events, signals, raw payloads) may hold personal data in clear, with short retention, and are deleted, never rewritten.
- **Evidence is immutable and hash-chained.** `audit_entry`, `level_change` and `confidence_change` have no update path. Each row stores `prev_hash` and `row_hash` (SHA-256 over canonical content + previous hash) in one chain per site. `teufelsberg verify` detects any modification or deletion. Retention deletes only whole chain prefixes, recording the last deleted hash in a `chain.truncated` entry.
- **Personal data in evidence only as tokens.** Evidence stores random tokens pointing into a `personal_data` vault from the moment it is written. Tokens are reused for the same value while it is retained (stable pseudonyms). Erasure sets the vault value to NULL after the configured period; evidence is untouched and becomes anonymous.
- **Keys protect the lookup index, not the pseudonyms.** The vault's HMAC key only prevents brute-forcing the lookup index; rotation recomputes the index for live values. Anonymization comes from erasing values, not from destroying keys.
- **External anchoring.** The chain head hash is shown in the UI, included in backups and logged daily so users can anchor it outside the system.
- **Backup.** A consistent online backup command and a verify-before-restore step ship with v0.1; vault keys are backed up separately.

## Consequences
- Evidence stays verifiable for its whole retention period while identifiable data disappears on schedule.
- Every writer of evidence must tokenize personal data; enforced by a test that scans evidence tables for clear IPs.
- Explanations are rendered at read time from templates and parameters, resolving tokens while values exist.
- Slightly more write cost per evidence row (one hash, possibly one vault lookup), negligible at the expected volumes.

## Amended
- 2026-12-13, [ADR 0068](0068-vault-values-sealed.md): the vault's values are sealed at rest under a key derived from the vault key.
- 2026-12-13, [ADR 0069](0069-split-vault-key.md): the vault key can be split in three shares, any two of which rebuild it in memory.
