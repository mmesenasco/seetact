# ADR 0069 — The vault key split in three shares

- Status: Accepted (amends 0012)
- Date: 2026-12-13
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Relates to: [ADR 0012](0012-evidence-integrity-and-personal-data.md), [ADR 0065](0065-signals-about-seetact-itself.md), [ADR 0068](0068-vault-values-sealed.md)

## Context
The vault key opens everything seetact keeps sealed: credentials, AI keys, second-factor secrets, channel secrets and, since ADR 0068, the vault's values. It is a secret beside seetact: whoever copies that secret and the database has all of it, offline, for as long as they like. Someone who compromises seetact keeps that power even after being noticed.

## Decision
1. **Optional split, 2 of 3.** `seetact vault split` divides the key with Shamir's scheme over GF(256) into three shares, any two of which rebuild it. The code is in the repository (`teufelsberg.shares`), tested against known vectors; no new dependency.
   - **A** replaces the key in seetact's secret (`SEETACT_SECRETS__VAULT_SHARE_FILE`).
   - **B** goes to the sentinel, on another node (ADR 0065), which hands it to seetact at each start.
   - **C** is for recovery, kept offline by a person (paper, a USB stick). It is written once.
2. **The key exists only in memory.** At start seetact rebuilds the key from A and a second share and never writes it. Each share carries a check value of the whole key, so a share from another split or another key is refused with a clear message.
3. **Recovery with C** (sentinel down or refusing): a person mounts C as `SEETACT_SECRETS__VAULT_RECOVERY_SHARE_FILE` for that start only. Each start with C is audited (`vault.recovery_share_used`) and becomes `seetact.vault.recovery_used`, notified at once on every site's channels.
4. **Without a second share, seetact does not start**: it stays not ready, and says what it waits for. Commands run on the host (`seetact verify`, `backup`) need the same second share.
5. **The sentinel's share** (B):
   - it is delivered for one start of seetact, encrypted for a key that start makes for itself, over the signed channel;
   - it is withheld after the sentinel sees a compromise, until a person releases it on the sentinel's node;
   - every delivery is reported on the sentinel's channels;
   - while another start of seetact still sends heartbeats, it is not given: a restart waits for the old start to stop, and a second seetact beside a running one raises an alarm after five minutes;
   - the sentinel keeps it sealed under a key derived from its own secret file.
   The share is asked for at `POST /share`, next to `/heartbeat`: a request signed with the shared secret carries an X25519 public key made for that start; the answer is the share sealed with AES-GCM under HKDF of the X25519 shared secret, with the start's id as associated data.
6. **Rotation** of a split key (`vault rotate-key --shares-dir DIR`) makes a new key and splits it at once. The old shares stop working.
7. **Not split:** nothing changes; the key stays a secret, as today.

## Consequences
- A copy of seetact's disk, volume, backup or secrets, without a second share, opens nothing sealed.
- Once the sentinel withholds its share, a compromised seetact loses the key at its next restart.
- **Limit:** someone who controls seetact while it runs reads the key from its memory. The split protects the disk, the backups and what follows a restart, not a live intruder in the process.
- **Limit:** with the sentinel unavailable and C out of reach, seetact does not start. The guide says where to keep C and how to test a recovery before it is needed.
- Every share must be kept apart from the others: two shares in the same place are the whole key.
