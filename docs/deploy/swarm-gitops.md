# Docker Swarm from Git (Portainer or plain CLI)

seetact runs as a one-replica Swarm stack defined in [`deploy/swarm/stack.yml`](../../deploy/swarm/stack.yml). The host pulls a ready image from GHCR; it never builds anything (ADR 0018). The stack file comes from Git, so a Portainer Git stack, or any tool that runs `docker stack deploy` from a checkout, keeps the deployment in step with the repository.

## What you need

- A Swarm with an arm64 or amd64 node for seetact. Its data (SQLite and the instance lock) lives on that node's local volume, so the stack is pinned to it. Never put the volume on NFS.
- A free TCP port on that node (default 8088). seetact publishes it on the node's own address (`mode: host`), so CrowdSec and your reverse proxy reach it at `http://<node IP>:8088` with no change to their stacks, and the real client address is preserved.
- Nothing to read the image: the published GHCR images are public. Only a private copy needs registry access (step 2).

## 1. Node, network, secrets, config (once, on a manager)

```bash
docker node update --label-add teufelsberg=true <node>

openssl rand -hex 32 | docker secret create tb_vault_key -
read -rs PW && printf '%s' "$PW" | docker secret create tb_admin_password - && unset PW   # at least 12 characters
TOKEN=$(openssl rand -hex 32)
printf '%s' "$TOKEN" | docker secret create tb_crowdsec_ingest -
echo "$TOKEN"   # goes into the CrowdSec notification header (step 4), then clear your scrollback
```

Keep a copy of the vault key in your password manager: without it, the personal data in the vault (IP addresses in evidence) cannot be resolved, even from a backup. Docker secrets cannot be read back.

Write the configuration and store it as a Docker config:

```yaml
# tb-config.yaml (no secrets in here)
server:
  forwarded_allow_ips: "192.0.2.20"   # your reverse proxy, so login limits see real client IPs
  public_url: "http://192.0.2.50:8088" # how your tools reach seetact (used in setup snippets)
sites:
  - name: default
    internal_networks: [192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12]
sources:
  - name: crowdsec
    plugin: crowdsec
    site: default
    secret_file: /run/secrets/crowdsec_ingest
    store_raw: true   # keep raw payloads for retention.raw_days (needed for the CrowdSec check)
    allowed_ips: [192.0.2.10/32]   # the host running the CrowdSec LAPI, as seen by seetact
```

If CrowdSec runs on the same node as seetact, its requests arrive from a Docker bridge gateway (for example `172.18.0.1`), not from the LAN address. Putting seetact on another node keeps `allowed_ips` simple, and keeps the monitor apart from what it monitors.

```bash
docker config create tb_config tb-config.yaml
```

All options are in [`config.example.yaml`](../../config.example.yaml). Docker configs are immutable: to change one, create `tb_config_2` and set `TB_CONFIG_NAME=tb_config_2` in the stack variables.

## 2. Registry access (only for a private image)

Skip this step for the public image. For a private copy, create a GitHub **personal access token (classic)** with only the `read:packages` scope. GHCR does not accept fine-grained tokens. In Portainer, go to *Registries → Add registry → Custom*, with URL `ghcr.io`, your GitHub username and the token. On the CLI, run `docker login ghcr.io` on the manager and deploy with `--with-registry-auth`.

## 3. The stack

In Portainer, go to *Stacks → Add stack → Repository*:

| Field | Value |
|---|---|
| Repository URL | `https://github.com/mmesenasco/seetact` |
| Repository reference | `refs/heads/main` (or a branch under test) |
| Compose path | `deploy/swarm/stack.yml` |
| Authentication | none: the repository is public (for a private fork, a fine-grained token with *Contents: read* on that repository only) |
| Environment variables | `TB_IMAGE_TAG=nightly` (and `TB_PORT` if 8088 is taken; `TB_SYSLOG_PORT` if 5514 is) |
| GitOps updates | polling (e.g. every 5 minutes), with image re-pull enabled |

**Keep the stack file and the image at the same version.** With `TB_IMAGE_TAG=nightly`, follow `refs/heads/main`: the stack file on `main` stays compatible with the last release, so also with the last night's image, which is newer. To run a release, set both to it: `TB_IMAGE_TAG=0.5.0` and the reference `refs/tags/v0.5.0`. The stack file on `main` may already use settings that an older image does not read, and the service would then start without them, for example without its vault key.

**Moving to a new release:**
1. Wait until the image exists. Pushing the `v*` tag starts a CI run that tests and builds the image for both architectures; the tag appears on `ghcr.io` only when its `image` job is green, about ten minutes later. A redeploy before that cannot pull the new tag, and Swarm keeps the running task on the old image.
2. In Portainer, change the reference and `TB_IMAGE_TAG` together, then use **Update the stack** (or **Pull and redeploy**) with the option to pull the image again. The stack's environment variables are applied only by that button: a redeploy started otherwise uses the values it had.
3. Check what runs: `docker service ls --filter name=<stack>` shows the image in the IMAGE column. If it still shows the old tag, the variable did not reach the stack; if it shows the new tag but `docker service ps <stack>_<service> --no-trunc` lists rejected tasks, the pull failed (often: the image was not published yet).

Image tags, built by CI for every `v*` tag and every night (ADR 0059), for amd64 and arm64:

- `:nightly` is `main` as it was at night: the CI run at 02:17 UTC, when `main` changed in the last 25 hours, runs the checks and every test and then publishes it. A merge to `main` publishes no image. To get one now, run *Actions → CI → Run workflow* on `main`. There is no `:main` any more: an older `:main` image stays where it was.
- `:feat-m2-ingest` follows that branch (`/` becomes `-`). Branch images are built only when you run the workflow manually on the branch (*Actions → CI → Run workflow*), so run it again after each push you want to deploy.
- `:sha-1a2b3c4` is one exact commit. Pin this tag when you want a deployment to stay put.
- A release: `:0.5.0` and `:0.5`, for amd64 and arm64.

A moving tag such as `:nightly` changes without any change in Git. That is why the polling option must also re-pull the image, otherwise Portainer keeps the old one. Updates stop the running task before starting the new one, so two instances never run together.

The same from the CLI:

```bash
TB_IMAGE_TAG=nightly \
  docker stack deploy --with-registry-auth -c deploy/swarm/stack.yml teufelsberg
```

## Adding a source later

A new source needs neither a Docker secret nor a configuration change (ADR 0020). Create it and its token in the running service:

```bash
TB='docker exec -it '"$(docker ps -qf name=teufelsberg_teufelsberg)"' teufelsberg'
$TB source connect canary --plugin opencanary --allowed-ip 192.0.2.9   # prints the setup, token inside
$TB source status canary --wait 120     # waiting → received, or why it was refused
$TB source list
```

The same is available through the API (`POST /api/v1/sources`, scope `admin`) and, later, the UI. Changes apply without a restart. Sources created this way cannot use file references (`secret_file`, `bouncer_key_file`): they authenticate with tokens only. To keep a source as code instead, declare it in the YAML (a new `tb_config_N`, then `TB_CONFIG_NAME`). The `tb_crowdsec_ingest` secret of this stack remains supported for CrowdSec.

## Adding the sentinel

The sentinel watches seetact from another node and raises an alarm on its own channels when seetact goes quiet or is tampered with ([sentinel](../sentinel.md)). On a manager:

```bash
docker node update --label-add seetact.sentinel=true <another node>
openssl rand -hex 32 | docker secret create tb_sentinel_secret -
printf '%s' '<the webhook signing key>' | docker secret create tb_sentinel_hook -
docker config create tb_sentinel_config sentinel.yaml    # from config.sentinel.example.yaml
```

Then uncomment the `sentinel` service and its config, secrets and volume in `stack.yml`, and the two `SEETACT_SENTINEL__` lines and the `tb_sentinel_secret` secret of the `teufelsberg` service, and redeploy.

## 4. CrowdSec and the UI

CrowdSec sends notifications from the LAPI. In the notification ([crowdsec.md](../integrations/crowdsec.md), step 2), on the LAPI host, use:

```yaml
url: http://<seetact node IP>:8088/ingest/crowdsec   # https:// with TB_TLS on
headers:
  Authorization: "Bearer <the TOKEN from step 1>"
```

The stack starts in plain HTTP (`TB_TLS`, default `off`; ADR 0049), and the Overview says that passwords travel in clear until you choose HTTPS. The token authenticates CrowdSec's requests, and `allowed_ips` restricts where they may come from.

To serve HTTPS from seetact, read [Before you turn HTTPS on](https.md#before-you-turn-https-on) first, then set `TB_TLS=self-signed` and `TB_TLS_HOSTNAMES` to the node's LAN address (and any name you use, comma-separated), so the certificate covers the address tools send to; changing it makes a new certificate at the next start. CrowdSec must trust the certificate: give it the file (`seetact tls show --pem`, or *Download the certificate* on the source's setup page), or set `insecure_skip_verify: true` in this notification only. Open the UI at `https://<node IP>:8088` and check the certificate's fingerprint against the one on the sign-in page and in `seetact tls show`.

With a reverse proxy in front (NPM, Traefik), keep `TB_TLS=off`, set `TB_COOKIE_SECURE=true`, and use upstream `http://<node IP>:8088`; or keep HTTPS behind it (upstream `https://<node IP>:8088`, with the proxy trusting or skipping the check of this certificate). Coming from 0.1.0-rc9, which served HTTPS by default: see [Going back to HTTP after 0.1.0-rc9](https.md#going-back-to-http-after-010-rc9).

## 5. Check

```bash
docker service logs teufelsberg_teufelsberg        # JSON logs; look for "started"
# on the labelled node:
docker exec $(docker ps -qf name=teufelsberg_teufelsberg) seetact verify
```

If the task keeps restarting, look for `"event": "startup_failed"` in the logs. Exit code **2** means the configuration is wrong (the line names the setting, never its value): fix the secret or config, because restarting will not help. Any other code is a crash worth reporting.

The source shows as `pending` until the first push and turns `ok` once CrowdSec sends a notification. Then follow the [real-installation check](../integrations/crowdsec.md#5-checking-a-real-installation).
