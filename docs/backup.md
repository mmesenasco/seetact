# Backup and restore

The evidence chain is only worth something if it survives a lost disk (ADR 0012). `seetact backup` covers the database and the stored raw bodies. **The vault key is never in a backup**: keep it in your password manager or secret store, separately.

```bash
seetact backup create /backups/tb-2026-11-25      # online: the server keeps running
seetact backup verify /backups/tb-2026-11-25      # before you rely on it, and before a restore
seetact backup restore /backups/tb-2026-11-25     # with the server stopped
```

## What a backup holds
A new directory (mode 0700) with:
- `teufelsberg.db`: a consistent copy made with SQLite's online backup API, safe while the server writes. With PostgreSQL, `teufelsberg.pgdump` is made with `pg_dump --format=custom` instead, which needs the PostgreSQL client tools of the server's **major version** on the machine running the command (on Debian and Ubuntu they are found under `/usr/lib/postgresql/N/bin` even when another version is the default). Mixed versions are refused with a message, because a newer `pg_dump` writes settings an older server rejects on restore;
- `raw/`: the stored request bodies;
- `manifest.json`: the version and build, the migration, the head (`seq` and hash) of every evidence chain, the vault key's check value (never the key) and the SHA-256 of every file.

Every backup is recorded on the global chain (`backup.created`, with the manifest's digest).

## Checking a backup
`backup verify` compares every file with the manifest: a missing, changed or extra file fails. For SQLite it also recomputes every hash chain in the copied database and compares the heads with the manifest. Someone who edits evidence in a backup and updates the digests is still caught, because the chain no longer verifies. Exit code 0 means the backup verifies.

A PostgreSQL dump is checked file by file only. To check its chains, restore it into a scratch database with `pg_restore` and run `seetact verify` against that database.

## Restoring
`backup restore DIR` runs only while no server uses the database (it takes the instance lock), and only after the backup verifies.
- It never overwrites a database that already holds evidence unless you pass `--force`.
- SQLite: the database file is replaced, and any leftover WAL files are removed so they cannot replay onto it.
- PostgreSQL: `pg_restore --clean --if-exists --single-transaction` into the configured database.
- The raw bodies are replaced by those in the backup.
- The restore is recorded on the global chain (`backup.restored`).

Then start the server and check `seetact verify`.

**Another vault key.** The server refuses to start with a key that does not belong to the database. After a restore with a different key (because the old one was lost), the command says so. You have two options:
- use the backup's key;
- run `seetact vault adopt-key`. It rebuilds the vault with the key in use, and is audited as `vault.key_adopted`.

Nothing in the evidence changes, but the vault's values were sealed with the lost key (ADR 0068): `adopt-key` erases them, as retention would, and says how many. Their tokens stay, so the evidence still verifies; the addresses and names behind them are gone. The credentials sealed with the lost key are gone too and must be entered again. Keep the key: it is what opens both.

## Schedule
- Back up daily, for example with a cron job or a Swarm/Kubernetes job running `seetact backup create /backups/$(date +%F)`.
- Copy the directory off the machine, and keep as many as your retention allows. A backup holds personal data (addresses in events and in the vault), so treat it like the database.
- Run `backup verify` on the copy from time to time.
- For continuous protection of a SQLite database, an external replication tool such as Litestream (Apache-2.0) can run next to the server. It is not part of seetact.
