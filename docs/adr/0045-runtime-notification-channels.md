# ADR 0045 — Notification channels and the digest schedule from the Settings page

- Status: Accepted
- Date: 2026-12-01
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: [ADR 0028](0028-business-grade-outputs.md) (channels in the configuration file), [ADR 0031](0031-runtime-settings.md) (Notifications read-only; no secrets in the database)

## Context
Notification channels (ADR 0028) and the weekly digest's schedule (ADR 0044) are set only in the YAML, with each secret in a file. The person who decides where alerts go (an IT manager, an MSP technician) is usually not the one who edits a container's configuration and restarts it. ADR 0031 foresaw this: Settings → Notifications was read-only "until notification channels become runtime settings". ADR 0031 also kept secrets out of the database. ADR 0020 has since stored the outbound credentials of runtime sources there, encrypted, and the same answer fits channel secrets.

## Decision
1. **Two origins, as for sources (ADR 0020).**
   - Channels in the YAML stay there, listed read-only.
   - Channels created from the Settings page or the API are rows of `notification_channel`, editable with `admin`.
   - A name is unique across both. If a YAML channel later takes a runtime channel's name, the YAML wins and the log says so.
2. **Kinds from the page:** webhook, Microsoft Teams, Slack and email. A syslog channel to a SIEM stays in the YAML: its TLS trust can name a file in the container, and the API never reads files (ADR 0020). It also belongs to installations managed as code.
3. **Secrets encrypted, never read back.**
   - **What counts as a secret:** the Teams or Slack URL, the webhook's HMAC key and the SMTP password.
   - **How they are stored:** in `channel_credential`, with AES-GCM under a key derived from the vault key for this purpose only. Each secret is bound to its channel and field, so a ciphertext cannot be moved to another one.
   - **What the API shows:** whether each secret is set, when, and by whom. In the change form, an empty secret field keeps the stored one.
   - **Vault key:** `vault rotate-key` re-encrypts the secrets. If the key is lost, the channel shows as not usable until its secrets are entered again.
   - **Clarification of ADR 0031:** "never in the database: secrets" means never in clear. The encrypted store of ADR 0020 is the one exception, now shared by sources and channels.
4. **Teams and Slack URLs point to the services' own hosts.**
   - Teams: `*.webhook.office.com`, `*.logic.azure.com` and `*.api.powerplatform.com`, the last two for Workflows and Power Automate.
   - Slack: `hooks.slack.com`.
   - The reason: such a URL is a bearer secret, and an admin token must not turn seetact into a client of any address.
   - The generic webhook keeps its current rules: https, or plain HTTP with `allow_http` for a receiver on the site's network.
5. **The same checks as the YAML.** A runtime channel is validated as a channel of the configuration file whose secret files are `@stored`, plus the checks on the secrets themselves. A change carries the revision last read, and a stale one is refused (409).
6. **No restart.**
   - A change replaces the channel in the set that the outbox, the notifier and the digest already share.
   - When a channel is deleted, notifications still queued for it are abandoned with `channel_removed` (ADR 0028), never dropped silently.
7. **The digest schedule** (`weekday`, `hour`) becomes a runtime setting of ADR 0031: the configuration file wins, then the database, then the default.
8. **Audit:** `notification.channel_created`, `notification.channel_changed` and `notification.channel_deleted` record the channel and the names of the fields that changed, never their values. Recipients' addresses are personal data and stay out of the evidence. A digest schedule change is `setting.changed`.
9. **A test button** sends the sample notification to any channel, YAML or runtime, at once, and shows the error code when delivery fails.

## Consequences
- Who decides where alerts go can set it up without touching the deployment, while GitOps installations keep doing it in YAML.
- Database backups now contain the notification channels and their recipients. Their secrets are unusable without the vault key, which ADR 0012 keeps out of the database.
- Two new tables (migration 0031) and one page: Settings → Notifications (`/settings/notifications`).
- `seetact notify list|test` sees the runtime channels too, so it needs the database.
