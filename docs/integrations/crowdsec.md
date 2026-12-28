# CrowdSec

seetact receives CrowdSec **alerts** pushed by the LAPI's HTTP notification plugin. It holds **no CrowdSec credentials** for this (least privilege, ADR 0006). An optional liveness probe with a read-only **bouncer key** tells a silent CrowdSec apart from a quiet one.

## What arrives

- One CrowdSec alert becomes one seetact event. Its `type` is the scenario (e.g. `crowdsecurity/ssh-bf`) and the `actor` is the source IP or range.
- The `target` is the **attacked service**: the `target_fqdn` of the alert's events (HTTP scenarios), or of the alert context if the events carry none. When several services were hit, all of them are listed in `attributes.targets`. A `target_fqdn` that is an IP address (a request to the bare address, with no host name) names no service and is personal data, so it is left out; with no name left, the event has no target. The agent that detected the attack is kept in `attributes.detector`.
- `target_fqdn` is the host name the client sent, so anyone can choose it. Declare the site's domains in Settings → Site (applies at once to new events), or in the configuration file under `sites` → `domains` (then restart; the file wins over the page). Subdomains are included; addresses, wildcards and a top-level domain alone are refused: a name under them, or a host name the inventory knows, stays the target; any other name, and the proxy's default host, is kept as an unverified `requested_host` and the event has no target, so invented names do not count as your services (ADR 0022, amended).
- A requested name that is not yours but **looks like one of your domains** is marked: `lookalike_of` (the domain it imitates) and `lookalike_kind`, one of `homoglyph` (look-alike characters: `examp1e.com`, a Cyrillic letter, `rn` for `m`), `typo` (one letter changed, added, removed or swapped; two from 10 letters on; never under 5 letters), `tld` (another ending: `example.co`) or `embedded` (your name inside a longer one: `example.com.attacker.net`, `example-login.com`). The event page says so in words, and such an event is not merged with other invented names from the same address. Names like these are often used for phishing or to test what your server answers; the alert level does not change because of them. Without domains nothing is compared.
- The alert context (for example `status`, `target_uri`, `method`, `user_agent`) is kept in `attributes.context`, bounded to 8 keys, 5 values per key and 120 characters per value.
- The source address appears **only** in `actor`, which retention pseudonymizes. CrowdSec's free-text `message` is not stored, context keys that hold addresses (`source_ip`, ranges) are skipped, and IP literals in context values are replaced with `<ip>`.
- The alert's own counter (`events_count`, the log lines in the bucket) is kept in `attributes.native_count`. It is **not** merged into seetact's occurrence count.
- Simulated alerts are flagged (`attributes.simulated`), never dropped.
- Community blocklist (CAPI) decisions are not alerts and are not sent.

## 1. Connect in one step

**From the web UI (admins):** Sources, then *Connect a tool*. Pick CrowdSec (under *Attack detection at the edge*), give the source a name and, optionally, the addresses allowed to send. The next page shows the same ready-to-paste steps, each with *Copy* and *Download as file*, and a live check that changes from *Waiting…* to *Received*, or tells you why a push was refused. The token is shown only on that page; from the source page, *Rotate* shows new steps (the old token keeps working for 24 hours).

From the command line:

```bash
# inside the seetact container (Swarm: on the node running it)
docker exec -it $(docker ps -qf name=teufelsberg) \
  seetact source connect crowdsec --plugin crowdsec --allowed-ip 192.0.2.18
```

This creates the source (or, if it is already declared in the YAML, uses it), issues its token, and prints the **complete notification file**, the `profiles.yaml` line and the test command, with the address and the token already in them (set `server.public_url` so the address is real rather than a placeholder). The token is shown only in that output. Through the API: `POST /api/v1/sources` with `"issue_token": "lapi"` returns `token` and the `setup` steps; `POST /api/v1/sources/crowdsec/tokens` does the same for an existing source.

Tokens: `source-token list crowdsec` (metadata only). To rotate, run `source-token rotate crowdsec`: it prints the notification file again with a new token, and the old token keeps working for 24 hours (`--grace-hours`, 0 to 168; 0 revokes it at once), then expires by itself, so the tool can be updated without a gap. With several active tokens, choose one with `--token <id>`. API: `POST /api/v1/sources/crowdsec/tokens/rotate` with `{"grace_hours": 24}`. To cut a token off immediately, `source-token revoke crowdsec <id>`.

To see whether it worked, add `--wait 120` to `source connect`, or run `seetact source status crowdsec --wait 120` afterwards: it prints *Waiting…* until the first push with the new token arrives, then *Received*, or, if a push was refused, the reason and what to change (a token damaged by copying, a wrong or revoked token, the address to add to `allowed_ips`, content the plugin could not read). The same is `GET /api/v1/sources/crowdsec/onboarding` (scope `read`).

If the source keeps getting 401, check the token you pasted without printing it: `seetact source-token check crowdsec` reads it from standard input and says whether it is valid, revoked, expired, for another source, or malformed. Copies through Markdown-aware apps often add `\` before `_`; the check names such characters, and the rejection is recorded as `malformed_token` rather than a plain authentication failure. A source may also use `secret_file` (a shared secret of at least 16 characters); both are accepted.

The endpoint is `POST https://<seetact>/ingest/crowdsec`. On Docker Swarm, see [swarm-gitops.md](../deploy/swarm-gitops.md#4-crowdsec-and-the-ui).

## 2. CrowdSec side: notification plugin (what the printed file contains)

On the host running the LAPI, create `/etc/crowdsec/notifications/http_teufelsberg.yaml`:

```yaml
type: http
name: http_teufelsberg
log_level: info

# Send the alert list as JSON, unchanged. seetact expects exactly this.
format: |
  {{.|toJson}}

url: https://teufelsberg.example.internal/ingest/crowdsec
method: POST
headers:
  Authorization: "Bearer <content of secrets/crowdsec_ingest>"
  Content-Type: application/json

# Batch alerts for up to 30 s, or send as soon as 20 are waiting.
group_wait: 30s
group_threshold: 20
# Delivery: CrowdSec retries, but has no persistent queue. A seetact outage
# longer than the retries loses notifications; freshness monitoring makes it visible.
max_retry: 5
timeout: 10s
```

**If seetact serves HTTPS** ([https.md](../deploy/https.md)), CrowdSec's HTTP plugin must trust its certificate, or it stops sending without a word on seetact's side. The plugin cannot be given a specific certificate to trust: either add seetact's certificate (the **HTTPS** box on the source's page) to the trust store of the CrowdSec host or container, or set `skip_tls_verification: true` in this notification only. The token still authenticates every request, and `allowed_ips` restricts where they may come from. After any change of certificate or protocol, the Overview names the push sources that have not sent since.

## 3. CrowdSec side: profiles

Notifications are attached to **profiles**: only alerts matching a profile that lists the plugin are sent. In `/etc/crowdsec/profiles.yaml`, add the plugin to the existing profiles:

```yaml
name: default_ip_remediation
filters:
  - Alert.Remediation == true && Alert.GetScope() == "Ip"
decisions:
  - type: ban
    duration: 4h
notifications:
  - http_teufelsberg
on_success: break
```

Do the same for `default_range_remediation`. To also send alerts that do **not** trigger a remediation, append a last profile:

```yaml
---
name: teufelsberg_all_alerts
filters:
  - Alert.Remediation == false
notifications:
  - http_teufelsberg
on_success: break
```

Then test and reload:

```bash
cscli notifications test http_teufelsberg
systemctl reload crowdsec   # or restart the container
```

A test notification appears as an event, and the source turns `ok` in `GET /api/v1/sources`.

## 4. Optional: liveness probe (recommended)

Without it, seetact only knows CrowdSec is alive when an alert arrives, so a push-only source is allowed 24 hours of silence before it turns `stale`. With the probe the window drops to 5 minutes.

```bash
cscli bouncers add teufelsberg-liveness   # prints the key once
```

Save the key to a secret file and add it to the source options:

```yaml
    options:
      lapi_url: https://lapi.example.internal:8080
      bouncer_key_file: /run/secrets/crowdsec_bouncer_key
      liveness_interval_s: 60
```

Set both `lapi_url` and `bouncer_key_file`, or neither: one without the other stops startup with a one-line error (`liveness_interval_s` is 10–3600 seconds, default 60). In the YAML, `bouncer_key_file` names a file. A CrowdSec source created in the UI, the API or the CLI keeps the key encrypted in the database instead (ADR 0020): enter it in the wizard or on the source's page (*Credentials*), send it as `credentials.bouncer_key_file` through the API, or use `seetact source credential set <source> bouncer_key_file` with the key on standard input.

Bouncer keys can only read decisions. The probe looks up a single documentation IP (`GET /v1/decisions?ip=192.0.2.1`), a cheap call. It never fetches the decision stream, which can hold hundreds of thousands of community decisions.

### An active ban beside an event
With the same address and key, the page of an event from an outside address says whether CrowdSec has an active ban on it now, whichever tool reported the event: until when, its scenario, and whether it comes from the community blocklist, a list, your own detections or a person. A ban from the community blocklist makes no alert, so this is the only place seetact can show it: an IDS that only watches may report traffic your bouncers drop a moment later.

It is context, not an outcome. An active ban does not prove that a bouncer was on the path, or that the ban was there when the event happened: the outcome the source reported stays, and nothing is counted as blocked because of it. When CrowdSec does not answer, the page says that seetact does not know.

seetact asks when a person opens the event (`GET /v1/decisions?ip=<address>`), keeps the answer for two minutes and asks at most 60 times a minute. The same answer is at `GET /api/v1/events/{id}/ban`: `status` (`banned`, `none`, `unknown`, `not_set_up`), `until`, `scenario`, `origin`, `source`.

## 5. Checking a real installation

The mapping is tested against recorded fixtures. To check it against your own
CrowdSec version:

1. Send a test notification and trigger one real alert (for example a scan
   from a machine you own against a service CrowdSec watches).
2. Look at the stored raw payload under `<data_dir>/raw/` (kept for
   `retention.raw_days`) and at the resulting events in the UI or
   `GET /api/v1/sources` (`last_event_at`, status `ok`).
3. Check: every alert became one event; `type` and `category` are what you
   expect for the scenario; `actor` is the attacker IP; `attributes.native_count`
   matches the alert's event count.

If something does not match, open an issue with the payload **sanitized
first**: replace every real IP with a documentation address (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) and remove machine names,
usernames and API keys. Never attach unsanitized logs.

## What the event page says
Each CrowdSec event is explained in words from CrowdSec's public scenario catalogue: the scenario's label and description, its ATT&CK tactics and the CVE it is about (ADR 0056). seetact ships a copy of the catalogue and refreshes it once a day from `hub-cdn.crowdsec.net` while a CrowdSec source exists; without network access the copy in the package is used. Custom scenarios that are not in the catalogue are explained by their name and category.

## Behind a CDN
If your site sits behind Cloudflare (or another CDN or reverse-proxy service), every request reaches your reverse proxy from the CDN's addresses. Unless the reverse proxy takes the visitor's address from the CDN's header, CrowdSec reads the CDN's addresses in the logs: its alerts name Cloudflare as the attacker, and its bouncer may block Cloudflare itself. seetact recognises Cloudflare's published ranges (ADR 0070): such an event says "CDN or proxy" on its page, is not matched against indicator lists, is not counted as an attacker on the live display, and *Needs attention* names the source until 7 days pass without such events.

The fix is at the reverse proxy, before CrowdSec reads its logs. For Nginx Proxy Manager, add to the proxy host's *Advanced* tab (or to a custom `http_top.conf` for all hosts) one `set_real_ip_from` line per range listed at https://www.cloudflare.com/ips/ and:

```nginx
real_ip_header CF-Connecting-IP;
```

Keep the list in step with Cloudflare's: it changes rarely, but it changes. Allow only Cloudflare's addresses to reach the origin, or anyone could send the header.

To see what Cloudflare itself stopped before it reached you, connect it as a source too ([Cloudflare](cloudflare.md)).

## Letting seetact ban
seetact can also act through CrowdSec: when a person approves a proposed ban on a case, a **responder** bans the address, or its /24, for a limited time. The ban lasts 4 hours unless the approver chooses otherwise, at most 24. seetact then undoes it. See [response](../response.md) for what a responder may do and the kill switch.

It needs a **machine** of its own on the Local API. A bouncer key can only read decisions; a machine logs in with a password and may create and delete them. Keep it apart from the bouncer key of the liveness probe.

1. On the Local API host, register the machine with a generated password:
   ```bash
   PASSWORD=$(openssl rand -base64 32)
   cscli machines add seetact --password "$PASSWORD" -f /dev/null
   echo "$PASSWORD"
   ```
2. In seetact, **Settings → Response → Add a responder**. Choose CrowdSec, set the Local API address and the machine name, and choose the site. Then store the password in its field. From the terminal instead: `seetact actuator credential set NAME password_file`, with the password on standard input. It is stored encrypted and never shown again.
3. **Check** it: seetact logs in and reads, writing nothing. Then enable it. Start in dry run if you want to see what approvals would do first.

**What seetact writes.** For each approved action, seetact creates one alert with:
- scenario `seetact/block_address` or `seetact/block_network`;
- the case and the proposal in its message;
- one decision: type `ban`, scope `Ip` or `Range`, origin `cscli`, and the chosen duration.

It shows in `cscli decisions list` and reaches your bouncers like any other ban. The undo deletes that decision (`DELETE /v1/decisions/{id}`); a decision already gone counts as undone.

**CrowdSec decides last.**
- An address or range in a CrowdSec allowlist, or kept out by a profile, gets no decision. seetact records the action as failed (`not_applied`) and never works around it.
- seetact also refuses on its own the site's own addresses, protected ranges and CDN addresses, before calling CrowdSec.

**Your own bans do not come back as detections.** If your profiles send every alert to seetact, the alerts of the `seetact/` scenarios are dropped by the collector. They are seetact's actions, recorded in its audit, not something CrowdSec detected, and they never raise the level.

**Safeguards on the connection.** seetact never follows a redirect with the password or the token, waits at most `timeout_s` (10 seconds by default), and caps the size of the answers. Use `https://` when the Local API is not on the same host or network.

## Known limits

- **Delivery is best effort.** CrowdSec retries failed notifications (`max_retry`) but does not queue them on disk. The pull fallback can reconcile gaps.
- **Profile coverage is your configuration:** alerts not matched by a profile listing `http_teufelsberg` are not sent.
- **Category and severity** come from a scenario-name table (`collectors/crowdsec/mapping.py`) with a safe default; rules in the level engine can refine them by `type`.

## Is it alive?
With `lapi_url` and a bouncer key, seetact checks CrowdSec's LAPI every minute: a broken CrowdSec shows within minutes. Without them, seetact only sees alerts, and a silent CrowdSec looks the same as a broken one for 24 hours. Then add a heartbeat from the CrowdSec host ([liveness.md](../liveness.md)).
