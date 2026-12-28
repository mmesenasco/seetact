# The sentinel

The sentinel is a second service, from the same image as seetact, that watches seetact from outside (ADR 0065). seetact sends it a signed heartbeat every minute; the sentinel raises an alarm on **its own channels** when:
- the heartbeat stops (3 minutes by default), including right after the sentinel starts;
- an evidence chain goes back, is rewritten at the same entry, or disappears: someone rebuilt it;
- a different seetact speaks (another installation, or a new vault key);
- seetact reports an action on itself (`docs/events.md`): a used decoy is **critical**, the others are alarms.

It warns, without alarming, when seetact restarts, changes version or changes the certificate it serves outside a maintenance window announced on the sentinel's node.

Why a second service: whoever takes control of seetact can silence seetact's own notifications. The sentinel has its own configuration, secrets and channels, never reads seetact's database or vault key, and cannot be changed from seetact's interface or API. Put it on **another machine** when you can: on the same host it sees the container stop, not the host.

## Setting it up
1. **A shared secret**, at least 16 characters: `openssl rand -hex 32`. seetact reads it from `SEETACT_SENTINEL__SECRET_FILE`, the sentinel from `secret_file` in its configuration. On Swarm: the secret `tb_sentinel_secret`.
2. **The sentinel's configuration**, from `config.sentinel.example.yaml`: the shared secret, its state directory and at least one channel. On Swarm: the config `tb_sentinel_config` and the secret `tb_sentinel_hook` (the channel's signing key).
3. **The service.** In `deploy/swarm/stack.yml` and `deploy/compose/docker-compose.yml` it is commented out: uncomment it and the matching lines of seetact's service. On Swarm, label the node it should run on: `docker node update --label-add seetact.sentinel=true <node>`.
4. **seetact's side:** `SEETACT_SENTINEL__URL` (for example `http://sentinel:8090/heartbeat`) and the secret file. Plain HTTP is accepted only to a private address or a service name on the same container network; use https otherwise. `sentinel.interval_s` changes the minute.
5. **Check:** `docker exec <sentinel> seetact sentinel test` sends a test message to every channel; `seetact sentinel status` shows the last heartbeat. When seetact cannot reach the sentinel for three intervals, seetact's Overview says so under *Needs attention*.

## The heartbeat
`teufelsberg.heartbeat/1`, signed like the notification webhook (`X-Teufelsberg-Timestamp`, `X-Teufelsberg-Signature: v1=` + HMAC-SHA256 of `timestamp.body`):
- an instance id (derived from the vault key), an id for this start, the version, a counter;
- the sequence and head of every evidence chain;
- the level and confidence of every site;
- the fingerprint of the certificate seetact serves;
- the new events about seetact itself: type, sites, count.

- the answers to the sentinel's questions (below).

No address, name or account crosses. The sentinel refuses a heartbeat with a wrong signature, a timestamp more than 5 minutes away, a counter already seen for the same start, or more than 64 KiB, and counts each refusal. After an event about seetact itself, the next heartbeat leaves at once.

## Anchoring
A head alone cannot show that a chain was rebuilt: someone with the database can rewrite an entry and recompute every hash after it, so that the head is consistent again. The sentinel therefore keeps a sample of the heads it saw (one an hour per chain, for a week) and, at most every 10 minutes, asks in its signed reply to a heartbeat for the hash of one of those entries. seetact answers on its next heartbeat. Then:
- the same hash: nothing to say;
- another hash: `chain_history_rewritten`, the chain was rebuilt;
- no such entry, and retention did not remove it: `chain_entry_missing`;
- no answer for three heartbeats: `unanswered` (an old or altered seetact may be speaking).

The questions travel on the heartbeat, in the direction that already exists: the sentinel needs no route to seetact and holds none of its tokens. A reply without the right signature asks nothing.

## The trap and the decoy source
Someone who takes seetact's database and vault key can decrypt every key its sources use to read other tools. A **decoy source** makes that theft visible: a paused source of a tool read by address and key (MISP, for example) whose address is the sentinel's **trap** and whose key is random. seetact never starts it. Whoever decrypts the keys and tries this one calls the trap, and the sentinel raises a critical alert on its own channels.

1. Turn the trap on in the sentinel's file (`trap:`, port 8443 by default). Give it a name that looks like a tool of yours (`misp.example.com`) in your DNS, and either a certificate for that name (`tls_cert_file`, `tls_key_file`) or your reverse proxy in front.
2. On seetact's host, with the sentinel configured: `seetact decoy source --name misp-prod --plugin misp-feed --site default --trap-url https://misp.example.com`. It prints the path that names this decoy at the trap. `seetact decoy list` shows it again.

**The trap** answers every path and method with the same 401 and never reads the request body. Each decoy (the first part of the path) raises at most one alert every 15 minutes, with the number of requests; past `per_minute` requests it answers 429. The full alert carries the caller's address, method and path; the short form carries only the decoy's name.

**The decoy source** is an ordinary paused source in seetact's lists and tables: what marks it is a value derived from the sentinel's secret, which reads like a plugin's cursor. Resuming it is refused and reported as a used decoy (`seetact.decoy.used`, level 4). Someone who also holds the sentinel's secret and reads the code can tell it apart; someone who tries stolen keys in bulk cannot. Retire it like any source when you no longer want it.

The trap is anonymous by design, as a decoy must be (ADR 0011), and it is a decoy for seetact's own keys, not a network sensor (ADR 0025): two narrow exceptions written in ADR 0065.

## Alerts
Each alert goes to every channel as a signed webhook, schema `teufelsberg.sentinel/1`, with the same headers as seetact's webhook channel:

```json
{"schema": "teufelsberg.sentinel/1", "id": "delivery id", "kind": "silent", "severity": "alarm",
 "text": "seetact has sent no heartbeat since 2026-12-12T20:00:00+00:00.",
 "at": "2026-12-12T20:03:10+00:00", "instance": "…", "details": {"since": "…"}}
```

- `kind`: `silent`, `resumed`, `chain_rewound`, `chain_rewritten`, `chain_missing`, `chain_history_rewritten`, `chain_entry_missing`, `unanswered`, `answering`, `instance_changed`, `restarted`, `version_changed`, `certificate_changed`, `signal`, `trap`, `share_withheld`, `share_released`, `share_delivered`, `share_two_starts`, `report`, `channel_down`, `channel_up`, `test`.
- `short`: the short form (below).
- `severity`: `critical` (a used decoy), `alarm`, `warning`, `info`.
- An alarm is sent once while its condition lasts. Silence resolves itself with `resumed`; the others stay open until a person clears them on the sentinel's node.
- A failed delivery is retried after 30 s, 1 min, 2 min and so on, at most an hour apart, for 24 hours; then it is given up and counted in `status`.
- With `report_every_h`, an `all is well` message with a running number goes out on that schedule. It is off by default.

## Channels
Channels are set only in the sentinel's own file. Three kinds, so that any destination you can reach with a few lines of your own works, without a connector per service:

| Kind | What it does | Delivered when |
|---|---|---|
| `webhook` (default) | signed JSON as above, over https (plain HTTP with `allow_http` for a receiver on your network) | it answers 2xx |
| `exec` | runs a program of yours with a **fixed argument list and no shell**: the alert as JSON on stdin, its short form in `SEETACT_SHORT`, and `SEETACT_KIND`, `SEETACT_SEVERITY`; a clean environment, one run at a time, `timeout_s` (30 by default) | it exits 0 |
| `spool` | writes each alert as a JSON file into `directory`, under a name starting with a dot and then renamed, for a container of yours that reads, sends and deletes it (ignore names starting with a dot) | the file is written; files still there after `stale_after_s` (300) mean the channel is down |

The program gets only `PATH`, `LANG` and the `SEETACT_` variables above: nothing of the sentinel's own environment. A program that needs more (a library path, a home directory) sets it itself, for example in a small wrapper script. The program of an `exec` channel runs inside the sentinel's container: build a small image `FROM` seetact's with your tools added, or use `spool` and a container of your own, in any language, sharing a volume. A bridge to a radio or SMS device stays yours, in your container: its licence never touches seetact's image.

**The short form** (`short` in every alert, `SEETACT_SHORT` for programs) is at most 180 bytes of ASCII, for SMS, radio or a pager: `SEETACT CRIT signal seetact.decoy.used north,south 18:42Z id=7f3a`. It holds the kind, a signal type, site names, a chain or channel name, a time and an id: never an address or a person's name, since a radio channel can be heard by others. Use an encrypted channel with a key of your own.

**Grouping** for narrow channels: `min_interval_s` lets at most one message of each kind through in that many seconds; the others are counted and a summary follows (`+4more` in the short form). A critical alert (a used decoy) is never held. Radio channels have duty-cycle limits that a burst would exhaust.

**Escalation**: with `escalation: {after_s: 300}`, an alert goes to the first channel only; when that channel has not delivered within the time, the next channel gets it, and so on. Without it, every alert goes to every channel at once.

**A channel that stops delivering** (three failures in a row, or a spool folder nobody empties) is reported on the other channels (`channel_down`), and again when it delivers (`channel_up`). `test_every_h` sends a test message to every channel on that schedule, so a channel that broke quietly shows up; `seetact sentinel test [CHANNEL]` sends one by hand.

## The vault share
With a split vault key (ADR 0069, [hardening](hardening.md#split-the-vault-key)), the sentinel keeps **share B** and gives it to each start of seetact.

- **Import it once**: `seetact sentinel share import --file vault-share-b.txt`, then restart the sentinel and delete the file. The share is kept in the state folder, sealed with a key derived from the sentinel's secret file: the volume alone does not give it. Only share B is accepted.
- **At each start**, seetact makes a key pair for that start only and asks `POST /share` (next to `/heartbeat`, signed with the shared secret). The sentinel answers with share B sealed for that key: someone who records or replays the exchange cannot open it. seetact rebuilds the vault key in memory and records `vault.share_received`. Until it has the share, seetact is not ready, and `/readyz` says why; it asks again every 15 seconds.
- **Every start that gets the share** is reported (`share_delivered`, info): if seetact did not just start, someone else asked with the shared secret.
- **A restart waits for the old start to stop.** While another start of seetact still sends heartbeats, the share is not given (`busy`); it comes once the old start has been quiet for two intervals. A second seetact that keeps asking beside a running one raises `share_two_starts` after five minutes, and never gets the share.
- **After a compromise the share is kept back.** A used decoy, a hit on the trap, a chain that went back, was rewritten or lost entries, an unanswered question, or another instance: the sentinel raises `share_withheld` (critical) and gives the share to nobody. A seetact that keeps running keeps its key in memory; the next start cannot open its vault. A person releases the share on the sentinel's node with `seetact sentinel release` once the cause is understood; the release is reported (`share_released`). Meanwhile, the recovery share C opens seetact ([hardening](hardening.md#split-the-vault-key)).

## On the sentinel's node
Run these in the sentinel's container (`docker exec`), never from seetact:

```bash
seetact sentinel status                 # last heartbeat, open alarms, deliveries waiting
seetact sentinel maintenance 30m        # no warning for restarts in the next 30 minutes
seetact sentinel clear [KEY]            # clear alarms someone has looked into
seetact sentinel test [CHANNEL]         # a test message on every channel, or on one
seetact sentinel share import --file F  # keep share B of a split vault key (ADR 0069)
seetact sentinel release                # give the share again after it was kept back
```

A maintenance window is announced only here: if seetact could announce one, whoever controls seetact could hide a restart behind it.

With the trap on, its port answers every request with 401 (above). `GET /healthz` answers for an outside monitor (the container's health check uses it); `POST /heartbeat` answers with the signed reply (`teufelsberg.sentinel-reply/1`), and `POST /share` with share B sealed for the start that asks (`teufelsberg.share/1`).

## The watcher
The sentinel raises an alarm when seetact goes quiet; the **watcher** raises one when the **sentinel** goes quiet, also when someone stops it first. It is the same image again, in a third place (a small computer at a relative's, a VPS), run with `seetact watcher serve` from its own file (`SEETACT_WATCHER_CONFIG`, example in `config.watcher.example.yaml`). It reaches neither seetact nor the sentinel.

**The beacon.** With `watcher:` in the sentinel's file, the sentinel sends a signed line every `every_s` (300 by default) on the channels named there:

```
SEETACT-BEACON 1 0a1b2c3d 1842 1765573200 0 v1=3e82bf90bc4cc11553150c3b6723d923
```

the sentinel's start, a running number, the time, its open alarms and a signature, under 100 bytes. Its secret is shared by the sentinel and the watcher only, not with seetact: whoever controls seetact knows the heartbeat's secret and must not be able to speak for the sentinel. The line is the beacon's short form too, so it travels unchanged over a webhook, a program of yours (`SEETACT_SHORT`) or a spool folder: a radio or an SMS can carry it. Mark a channel that leads to the watcher `only_beacons: true`, so alerts never go there.

**The watcher** takes beacons on `POST /beacon` (the sentinel's webhook as it is, or the bare line) and from `inbox`, a folder where a bridge of yours drops what it received another way (one file each, the line anywhere in it). Then:
- no valid beacon for `silence_after_s` (900 by default, also right after it starts): `silent`, an alarm; the next beacon: `resumed`;
- a new start of the sentinel: `sentinel_restarted`, a warning; three or more beacons missing in a row: `beacons_lost`, a warning (a radio loses some);
- a wrong signature, a replay or a beacon over 15 minutes from its clock: ignored and counted.

Its alarms go to its own channels, the same three kinds as the sentinel's. On a slow radio channel send a beacon every 30 minutes and wait 90. Times are set only in the two files.

```bash
seetact watcher status                  # last beacon, open alarms
seetact watcher test [CHANNEL]          # a test message on every channel, or on one
```

**Without a watcher**, the same idea with tools you may have: a webhook channel of the sentinel's to an uptime monitor in push mode (Uptime Kuma, Healthchecks) with `report_every_h`, or a Home Assistant automation that expects it.

## Limits
- Someone who controls seetact while it runs has the shared secret and can keep sending heartbeats that look normal, and answer the questions truthfully as long as the database is not rewritten. The sentinel catches silence, rebuilt chains (with anchoring, even with a consistent head), another instance, restarts and the use of decoys; it cannot catch an intruder who changes nothing and touches no decoy.
- The vault share protects the disk, the volumes and the backups, and what follows a restart. Someone who has seetact's secrets (share A and the shared secret) and reaches the sentinel before any sign of compromise can ask for share B like a start of seetact would: the delivery is reported, and a second seetact beside a running one is refused. Keep the sentinel on a network only seetact reaches.
- Someone who controls the sentinel's node can silence it: that is what the watcher is for (above). Someone who controls both the sentinel and the watcher can silence everything; put them in places that do not fall together.
