# OpenCanary

seetact receives OpenCanary log records pushed by OpenCanary's own `WebhookHandler`. It holds **no credentials** for the canary, and nothing is installed on it.

## What it does

- Each log record becomes one event with category `honeypot` and type `opencanary.<service>.<action>` (for example `opencanary.ssh.login_attempt` or `opencanary.portscan.nmap_os`). The `actor` is the source address and the `target` is the canary's `device.node_id`. Logtype codes follow OpenCanary 0.9.10 (`opencanary/logger.py`). An unknown logtype becomes `opencanary.unknown`: it is kept, never dropped.
- Severity orders intent:
  - a configured decoy credential used (`honeycred`): highest;
  - a file opened on the SMB share;
  - a login attempt;
  - a connection or scan;
  - a page or banner.

  A canary hit from an **internal** address (`internal_networks` of the site) is flagged as such. The alert-level engine treats it as a strong signal.
- The canary's startup and ping messages produce no event. They count as a sign of life, like any authenticated push.

## Personal data

- **Attempted passwords are never stored.** Not in events, not in logs, and not in the raw store, which is **off by default** for this source because raw bodies contain them. An attempted password can be a real one typed at the wrong host.
- **Usernames are stored only as a pseudonym** (`attributes.username_pseudonym`). It is a keyed hash, made with the vault key and specific to each site. The same username always gives the same pseudonym, so repeated attempts can be told apart, but the clear value is never written anywhere.
- The source address appears only in `actor`, which retention pseudonymizes. Other values (paths, user agents, versions) have IP literals replaced with `<ip>` and are capped at 200 characters.

## 1. Connect in one step

**From the web UI (admins):** Sources, then *Connect a tool*. Pick OpenCanary (under *Decoys*), give the source a name and, optionally, the addresses allowed to send. The next page shows the same ready-to-paste steps, each with *Copy* and *Download as file*, and a live check that changes from *Waiting…* to *Received*, or tells you why a push was refused. The token is shown only on that page; from the source page, *Rotate* shows new steps (the old token keeps working for 24 hours).

From the command line:

```bash
# inside the seetact container (Swarm: on the node running it)
docker exec -it $(docker ps -qf name=teufelsberg) \
  seetact source connect canary --plugin opencanary --allowed-ip 192.0.2.9
```

This creates the source, issues its token, and prints the **complete handler block** for `opencanary.conf` with the address and the token already in it (set `server.public_url` so the address is real rather than a placeholder). Paste the block, restart OpenCanary, and the source turns `ok` on the canary's startup message. The token is shown only in that output. Through the API, the same is `POST /api/v1/sources` with `{"name": "canary", "plugin": "opencanary", "allowed_ips": ["192.0.2.9/32"], "issue_token": "canary-1"}`: the response carries `token` and the `setup` steps.

To keep the source as code instead, declare it in the YAML (`plugin: opencanary`, `allowed_ips`) and run the same `source connect` command: for an existing source it only issues a token and prints the block.

Tokens: `source-token list canary` (metadata only). To rotate, run `source-token rotate canary`: it prints the handler again with a new token, and the old token keeps working for 24 hours (`--grace-hours`, 0 to 168; 0 revokes it at once), then expires by itself, so the tool can be updated without a gap. With several active tokens, choose one with `--token <id>`. API: `POST /api/v1/sources/canary/tokens/rotate` with `{"grace_hours": 24}`. To cut a token off immediately, `source-token revoke canary <id>`.

To see whether it worked, add `--wait 120` to `source connect`, or run `seetact source status canary --wait 120` afterwards: it prints *Waiting…* until the first push with the new token arrives, then *Received*, or, if a push was refused, the reason and what to change (a token damaged by copying, a wrong or revoked token, the address to add to `allowed_ips`, content the plugin could not read). The same is `GET /api/v1/sources/canary/onboarding` (scope `read`).

If the source keeps getting 401, check the token you pasted without printing it: `seetact source-token check canary` reads it from standard input and says whether it is valid, revoked, expired, for another source, or malformed. Copies through Markdown-aware apps often add `\` before `_`; the check names such characters, and the rejection is recorded as `malformed_token` rather than a plain authentication failure. A source may also use `secret_file` (a shared secret of at least 16 characters); both are accepted.

## 2. OpenCanary side (what the printed block contains)

`source connect` prints this block for you. For reference, the handler goes in the `logger.kwargs.handlers` section of `opencanary.conf`, next to any you already have:

```json
"teufelsberg": {
    "class": "opencanary.logger.WebhookHandler",
    "url": "http://<seetact>:8080/ingest/canary",
    "method": "POST",
    "data": {"message": "%(message)s"},
    "status_code": 202,
    "headers": {
        "Authorization": "Bearer <token>",
        "Content-Type": "application/json"
    }
}
```

- **`status_code: 202`** is required. seetact answers 202 Accepted, and the handler treats any other code than the one configured (default 200) as a failure and prints an error.
- The `Content-Type: application/json` header makes the handler send JSON. Without it the body is form-encoded, which is also accepted.
- **Over HTTPS with seetact's own certificate** ([https.md](../deploy/https.md)), add `"verify": "/etc/opencanaryd/seetact.crt"` (the path where you saved *Download the certificate*) to the handler: OpenCanary passes it to `requests`, which otherwise refuses the certificate. The address in `url` must be one the certificate covers (`server.tls.hostnames`, `TB_TLS_HOSTNAMES` on Swarm). A refused connection loses the record: the handler does not retry. **OpenCanary also sends a message when it starts, and if that one fails (a certificate it cannot verify, a wrong address) the process stops with `Failed to load application`: no decoy service listens at all.** Before you give OpenCanary a new certificate or URL:
  1. check that the certificate covers the address in `url`: `openssl x509 -noout -ext subjectAltName -in seetact.crt`;
  2. try the URL from the OpenCanary host: `curl --cacert seetact.crt https://<address>/ingest/<source>` must answer (401 without a token is fine; a TLS error is not);
  3. after the change, check that the decoy ports listen again (`ss -tlnp` on the host, or the container's log). On Docker Swarm, `docker service rollback <service>` brings back the previous configuration.
- Restart OpenCanary. Its startup message reaches seetact, and the source turns from `pending` to `ok`.

## Freshness

A honeypot is silent when nothing happens, and OpenCanary sends no periodic heartbeat, only its startup message. Silence must not read as safety for ever, so the source turns `stale` after **7 days without any push** (`expected_freshness_s` to change it). A stale honeypot lowers the confidence state; it never raises the level.

A liveness probe (a TCP connection from seetact's address, listed in the canary's `ip.ignorelist` so it raises no alert) is planned once it has been validated on a real canary.

## Known devices that touch a decoy
A router identifying devices, a monitoring probe or an inventory tool may touch a decoy every time the decoy's host reconnects, and each time the level goes to 4. Do not put that address on the scanner allowlist: the decoy would be blind to it if it were compromised. Open the event and choose *Expect this from this address*: only that event type from that address (and, by default, on that decoy) stops counting, for at most 180 days, and by default the event you started from is dismissed too, so the level drops now. Anything else it does still raises the level, and a decoy credential always does (ADR 0038, docs/engine.md).

## Known limits

- **macvlan:** a canary on a Docker macvlan network cannot reach services published on **its own host**, and that host cannot reach the canary. Run seetact on another node, or add a macvlan shim interface on the host.
- **Delivery is best effort:** the handler sends each record once, with no retry or queue. A record lost while seetact is down is not recovered.
- One handler call per record: a large scan produces many requests. Limits and aggregation (data-model.md, "Ingest limits") keep that bounded.

## Is it alive?
OpenCanary sends nothing while nobody touches a decoy, so without a heartbeat seetact can only notice after 7 days of silence. Add a heartbeat from the canary's host ([liveness.md](../liveness.md)): a cron line with `curl` every 5 minutes, and `heartbeat_interval_s: 5m` on the source. Do not probe the decoy ports for this: that would raise the honeypot's own alerts.
