# Protecting seetact itself

seetact holds what an attacker wants: the alert level people trust, the evidence chains, personal data, and keys to the tools its sources read. This page says how to protect it and how to notice when someone goes after it. It complements the [threat model](threat-model.md), which lists what seetact itself does.

The principle: the more valuable and internal a component is, the further from it the signal of its compromise should be. seetact sees attempts against it while it is intact; once someone controls its host, only something outside can still raise the alarm.

| Stage of an attack | Example | Who notices reliably |
|---|---|---|
| Probing | requests to the management port, wrong passwords, random tokens | seetact, as long as the signal leaves it at once |
| Sign-in with valid credentials | a stolen password, a token found on a disk | seetact, with a second factor and the decoys below |
| Control of the host or container | `docker exec`, reading the data volume and the vault key | the host, not seetact (see "Watch the host") |
| Use of the loot, or silencing | decrypted keys used elsewhere; seetact stopped or quietly changed | something outside: decoys that sound when used, a watcher that sounds when the signal stops |

## What you can do today

### Keep the vault key apart from the data
- Give the vault key as a Docker or Swarm secret (`SEETACT_SECRETS__VAULT_KEY_FILE`), as the sample deployments do, never as a file in the data volume. Someone with the database and the key decrypts every credential seetact holds; someone with only one of them does not.
- The key is never in a backup. Keep a copy of it offline, apart from the backups ([backup](backup.md)).
- The vault's values (addresses, names, accounts) are sealed with a key derived from the vault key (ADR 0068). Events, signals and raw bodies keep them in clear for their short retention: encrypt the backups and the disk or volume that holds the database.

### Split the vault key
With `seetact vault split --out DIR` (server stopped), the key becomes three shares, any two of which open it (ADR 0069). The whole key is then nowhere on disk: seetact rebuilds it in memory at each start.
- **Share A** replaces the key in seetact's secret store: `SEETACT_SECRETS__VAULT_SHARE_FILE`, and remove `SEETACT_SECRETS__VAULT_KEY_FILE`. A generated key file in the data folder is deleted by the command.
- **Share B** is for the sentinel, on another node: `seetact sentinel share import --file vault-share-b.txt` there. seetact asks for it at each start, and the sentinel keeps it back after a sign of compromise until a person releases it ([sentinel](sentinel.md#the-vault-share)). Without a sentinel, keep it like share C.
- **Share C** is for recovery: write it on paper or keep it on a USB stick, offline, with a person you trust. `--recovery-to-screen` prints it instead of writing a file.
- To start with a second share, mount it as `SEETACT_SECRETS__VAULT_RECOVERY_SHARE_FILE` for that start only, then remove it. seetact reports every such start on every channel (`seetact.vault.recovery_used`). Commands on the host (`seetact verify`, `backup`) need it too.
- Without a second share seetact does not start; `/readyz` says what it waits for. Try a recovery start once, before you need it.
- Never keep two shares in the same place: two shares are the whole key. Delete the share files from the folder `vault split` wrote them to once each is in its place.
- `seetact vault rotate-key --shares-dir DIR` makes a new key and splits it at once; the old shares open nothing any more.

### Make sign-in hard to abuse
- Require a second factor for admins, or for everyone (Settings → Access; [users](users.md)), and better a **security key** (`auth.security_key_required: admins`): a key cannot be phished, and a stolen password and app code are not enough without it.
- Use single sign-on where you have it and turn off sign-in with a password; keep one or two emergency accounts with a second factor (ADR 0063).
- Give people the smallest role and only their sites (ADR 0062). Create API tokens with the fewest scopes and sites they need, and revoke the ones nobody uses.

### Keep the management port off untrusted networks
Let only your administration network reach the web interface and the API, with a firewall rule or an access list on the reverse proxy. Sources need only their ingest endpoints.

### Hold the least privilege on other tools
Prefer sources that push to seetact. Where a source reads a tool, give it a key that can only read, and replace that key at the tool if the database and the vault key may have leaked together.

### Watch seetact from outside
- Run the sentinel (below), and point an uptime monitor on yet another machine at the sentinel's `/healthz`. Without a sentinel, at least point a monitor at seetact's `/readyz`: nothing inside seetact can notice that seetact itself has gone quiet.
- Ship the logs to another machine, at least the daily `chain_heads` line ([monitoring](monitoring.md)), and copy the evidence chain there on a schedule with [`seetact export`](export.md). Run `seetact verify` on a schedule too, with its result sent outside. A chain head kept elsewhere is what shows a chain rebuilt from scratch.

### Watch the host
- **Docker events.** Forward `docker events --filter event=exec_start --filter container=<seetact>` to a notification channel. A shell in the container is the simplest way to read the vault key. Your own CLI commands raise the same notice, which also works as a reminder.
- **File access.** Audit reads of the secrets path and the data volume (for example with auditd on Linux). Check on your platform that reads made from inside the container are seen.
- **Decoy files** from an external canary-token service, placed where an intruder would look for keys, are a useful addition. seetact does not integrate them (ADR 0023).

### Read what seetact reports about itself
Bursts of failed sign-ins, sign-ins from a new network, new admins and admin tokens, removed second factors, changed credentials, channels, vault keys and ways of signing in, emergency accounts used and restored backups are events (`docs/events.md`). They are sent at once to every notification channel and listed under *Needs attention*. Make sure at least one channel reaches a phone, and dismiss them once someone has explained them: one by one on the event page, or a whole type at once with *Mark as explained* on the Overview.

### Leave decoys
A decoy is something nothing legitimate uses, so any use of it means someone found it where it was left.
- `seetact decoy token --name backup-script --owner <your login>` prints an API token that looks like any other. Put it where an intruder would look for keys: a `.env` file or a backup script on the host, a password manager entry with a tempting name. It never opens anything.
- `seetact decoy account --login backup-admin` creates an account with no password and no role. Any attempt to sign in with it is reported.
- Each use is an event, `seetact.decoy.used`, sent at once to every channel, and raises the level to at least 4 on every site. Treat the place where the decoy was left as compromised.
- `seetact decoy source --name misp-prod --plugin misp-feed --site default --trap-url https://misp.example.com` creates a paused source whose address is the sentinel's trap and whose key is random: whoever decrypts the keys from a stolen database and tries it raises a critical alert at the sentinel ([sentinel](sentinel.md)). It needs the sentinel with its trap on.
- `seetact decoy list` shows them; the token list and the Users page mark them. Revoke a decoy token, or erase a decoy account, to retire it.

### Run the sentinel, and a watcher far away
A second service from the same image, ideally on another machine, with its own configuration, secrets and channels that seetact cannot change ([sentinel](sentinel.md)). seetact sends it a signed heartbeat every minute; it raises an alarm when the heartbeat stops, when an evidence chain goes back or is rewritten (asking now and then for the hash of an entry it saw, so a chain rebuilt with a consistent head is caught too), when another seetact speaks, and when seetact reports an action on itself (a used decoy is critical). Point its channel at a destination that can only receive, such as a push topic with a publish-only token; for a second, independent path use a program or a spool folder of your own (an SMS modem, a radio, a siren) with the short form, and escalation from one to the other. Announce maintenance on its node before a planned restart.

Then put a watcher in a third place (`seetact watcher serve`, [sentinel](sentinel.md#the-watcher)): it expects the sentinel's signed beacon and raises an alarm on its own channels when it stops, also when someone silences the sentinel first. The beacon fits a radio or an SMS, so the watcher can be reached by a path that does not depend on your internet connection.

## Planned

The following are designed and not yet built (ADR 0065). Each item will move to the section above when it ships.
- **An instance seal.** A security key present at the sentinel's node: without it, people can only read, while detection and notification carry on.
- **A Settings page** that shows which of these protections are in place on this instance and what each one leaves uncovered.

## Limits
- Someone who controls seetact while it runs can read anything it holds in memory and can keep sending signals that look normal. The measures above catch silencing, rebuilt chains and used decoys; they do not catch an intruder who changes nothing and touches no decoy.
- Root on the host means control of seetact. Run it on a host you trust.
