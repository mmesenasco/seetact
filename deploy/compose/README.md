# Docker Compose

Two compose files, the same service:

| File | Image | When |
|---|---|---|
| `docker-compose.yml` | built from this checkout (`teufelsberg:dev`) | development, or a machine with the source |
| `docker-compose.published.yml` | pulled from GHCR (`ghcr.io/mmesenasco/seetact`; until 1.0 the same image is also published as `ghcr.io/mmesenasco/teufelsberg`) | a test lab or a small installation: nothing to build |

## With the published image
1. **Read access (only for a private image).** The published images are public and need no login. If you pull a private copy, create a GitHub **personal access token (classic)** with only the `read:packages` scope (GHCR does not accept fine-grained tokens), keep it in your password manager, then:
   ```bash
   docker login ghcr.io -u <your GitHub user>     # paste the token as the password
   ```
   `unauthorized` or `denied` when pulling means the login is missing or the token lacks `read:packages`.
2. **Secrets.**
   ```bash
   cd deploy/compose            # or any directory holding the compose file
   mkdir -p secrets
   openssl rand -hex 32 > secrets/vault_key            # keep a copy in your password manager
   printf '%s' 'choose-a-long-password' > secrets/admin_password
   ```
3. **Start.**
   ```bash
   docker compose -f docker-compose.published.yml up -d
   ```
   Open http://localhost:8080 and sign in as `admin`. seetact starts in plain HTTP; to serve HTTPS, set `SEETACT_SERVER__TLS__MODE` to `self-signed` in the file and read [https.md](../../docs/deploy/https.md) first.

### Which tag
- **A release, for example `0.5.0`** (the default in the file): multi-arch, amd64 and arm64. Choose another with `TB_IMAGE_TAG=0.1.0 docker compose -f docker-compose.published.yml up -d`, or write it in the file.
- **`nightly`**: built each night from the main branch, multi-arch as well (amd64 and arm64).
- **`sha-<7 characters>`**: one exact build.

The running version is in the banner at the bottom of every page and in `GET /api/v1/status`.

### Configuration file
Sites, the syslog listener and sources declared in YAML (see `config.example.yaml`): put the file next to the compose file as `config.yaml`, and uncomment `SEETACT_CONFIG` and the `config.yaml` volume line. After a change to the file, recreate the container, or it keeps the old configuration:
```bash
docker compose -f docker-compose.published.yml up -d --force-recreate
```
If the container stops at startup, `docker compose -f docker-compose.published.yml logs` shows `startup_failed` with the configuration key that is wrong.

### Upgrade
Change the tag, then `docker compose -f docker-compose.published.yml pull && docker compose -f docker-compose.published.yml up -d`. The database is migrated at startup; take a backup first (`docs/backup.md`).

## Syslog
To receive syslog from devices (FortiGate, OPNsense, ESXi…), uncomment the `5514:5514/tcp` port (and `6514` for TLS) and read `docs/integrations/syslog.md`: Docker must keep the sender's address, which it does with a plain port mapping on Linux.

> **Upgrading from an earlier release?** Variables now start with `SEETACT_`. The old `TEUFELSBERG_` names keep working until 1.0, and the settings pages list the ones still in use; `seetact config env` prints the new name of each (ADR 0042).
