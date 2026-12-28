# Notifications

seetact tells people when the alert level or the confidence changes (ADR 0028). Notifications go where an SME or an MSP already looks:
- a signed webhook, for a ticketing system, an automation tool or your own receiver;
- Microsoft Teams;
- Slack;
- email;
- syslog, for a SIEM (CEF or JSON over TCP, TLS or UDP).

Notifications are outputs, not actions: they change nothing on the receiving system.

## What is sent
One message per change and per channel:
- the site;
- the level (old and new), or the confidence state;
- the reason in plain language;
- the triggers;
- up to five top contributions (source, class, score, and the entity when allowed);
- a link to the history page when `server.public_url` is set;
- when the level rises to 3 or more, or the confidence falls, the response guide (ADR 0043, `docs/response-guides.md`): its first three steps, the roles to call and a link to the full guide.

Every message says the site's mode: observe-only while no responder of the site can act, otherwise that seetact changes your systems only through actions a person approved or allowed in advance (`observe_only` in the webhook body).

**Actions on seetact itself** (ADR 0065, see `docs/events.md`): a burst of failed sign-ins, a sign-in from a new network, a new admin or admin token, a removed second factor, a changed credential, vault key, channel or way of signing in, an emergency account used, a backup restored. Each new one is sent at once to **every channel that serves one of its sites, whatever the channel's `changes` and `min_level`**: a channel that missed them would be the silence they are about. A channel gets one message per event, naming all its sites; repeats inside a burst of failed sign-ins grow the event's count without a new message. The message carries seetact's own sentence about what happened and a link to the event page, never an address or a name.

**Personal data.** Addresses and usernames are personal data (ADR 0012), so they are left out unless the channel sets `include_personal_data: true`. The same holds for the incident contacts in a guide (names, phone numbers, e-mail addresses of your staff and partners): without the opt-in, the message names only the roles to call. Asset names (a host or a service) are always included. Values that come from ingested data are treated as hostile: they are truncated, stripped of control characters, and escaped for each format, so they cannot add links or mentions to a Teams or Slack message, or headers to an email.

## The weekly digest
Once a week a channel can receive a summary of the past seven days (ADR 0044, built from the period summary in `docs/summary.md`). It opens with what seetact could not see, then gives the highest level, the findings against the previous week, the sources that were silent and for how long, and what to look at this week.

- **Opt in per channel** with `digest: true`. Existing channels do not start receiving digests after an upgrade. Syslog channels never receive one: a SIEM gets events, not summaries (the setting is refused there).
- **When:** `digest.weekday` and `digest.hour` (default Monday at 08:00), set in Settings → Notifications or in the configuration file (which then wins), in each site's own time zone (Settings → Site; UTC when none is set). The period ends at that moment and starts seven days before.
- **Formats:** email carries the full digest, with the most severe findings and the patterns that matched. Teams and Slack carry the opening sentence, the key numbers, what was silent, what to look at and a button to the printable report. The webhook carries the summary as JSON, `"type": "weekly_digest"`, with the rendered lines and the full `summary`. The link needs `server.public_url`.
- **Personal data** follows the channel's `include_personal_data`, as for every notification: without it, the digest names no attacker addresses or usernames.
- **Delivery** goes through the same outbox, with the same retries. Each site and week is recorded in `digest_run`, so a digest goes out once whatever restarts in between. If seetact was not running at the scheduled moment, it sends the latest missed week once when it starts again, marked as late ("weekly summary (late)"); older missed weeks are not sent. A new installation waits for its first scheduled moment rather than sending a week it never watched.

## Delivery
- A change and its notifications are written in **one transaction** (the `notification_outbox` table). A crash or a receiver outage delays a notification but cannot lose it.
- A failed delivery is retried after 30 s, 1 min, 2 min, and so on, at most one hour apart.
- After 24 hours of failures the notification is **abandoned**. It stays visible, because silence of an output is not safety:
  - in `GET /api/v1/notifications`, which gives each channel's backlog, failures, last success and last error code;
  - in `GET /api/v1/status`;
  - in the logs (`notification_abandoned`);
  - in `/metrics` (`teufelsberg_notifications_failed`, see `docs/monitoring.md`).
- Error codes are short and never contain the receiver's own text, for example `http_503`, `timeout`, `connect_error`, `smtp_auth` or `channel_removed`.
- Delivered and abandoned notifications are purged after 7 days.

## Channels from the Settings page
Admins add, change and delete channels in **Settings → Notifications** (`/settings/notifications`), or through the API, without a restart (ADR 0045). Channels in the configuration file are listed there too, read-only.

- **Kinds:** webhook, Microsoft Teams, Slack and email. A syslog channel to a SIEM is set in the configuration file.
- **Secrets are encrypted and never shown again.** The Teams or Slack URL, the webhook's signing key and the SMTP password are stored with AES-GCM, under a key derived from the vault key. The page and the API say whether each is set, when, and by whom. In the change form, leaving a secret empty keeps the stored one. `seetact vault rotate-key` re-encrypts them; if the vault key is lost, the channel shows as not usable until its secrets are entered again.
- **Teams and Slack URLs must point to the services' own hosts:** for Teams, `*.webhook.office.com`, a Power Automate or Logic Apps flow (`*.logic.azure.com`, `*.api.powerplatform.com`); for Slack, `hooks.slack.com`. The generic webhook can point anywhere over https, or plain HTTP with *Allow plain HTTP* for a receiver on your network.
- **Send a test** delivers the sample notification at once and shows the result. It works for every channel, including those in the configuration file.
- **Changes apply at once.** A deleted channel stops receiving notifications, and those still queued for it are abandoned with `channel_removed`.
- **Audit:** each change is recorded (`notification.channel_created`, `notification.channel_changed`, `notification.channel_deleted`), naming the channel and the fields that changed, never their values. Recipients' addresses are personal data and stay out of the evidence.
- **Concurrent edits:** a change carries the revision last read, and a stale one is refused.
- **A name used in both places:** a channel in the configuration file hides a runtime channel with the same name, and the log says so (`notification_channel_shadowed`).

API (scope `admin`, except reading the digest schedule):

| Method and path | What it does |
|---|---|
| `GET /api/v1/notifications/channels`, `GET …/channels/{name}` | the channels with their origin (`config` or `runtime`); no secret |
| `POST /api/v1/notifications/channels` | create: `name`, `kind`, the settings below, and `credentials` (`url` for Teams and Slack, `secret` for the webhook, `smtp_password` for email with a user name) |
| `PATCH …/channels/{name}` | change the settings given, with `revision`; `credentials` optional |
| `PUT …/channels/{name}/credentials/{field}` | replace one secret: `{"value": ..., "revision": N}` |
| `DELETE …/channels/{name}?revision=N` | delete the channel and its secrets |
| `POST …/channels/{name}/test` | send the sample notification; returns `delivered` and an error code |
| `GET /api/v1/settings/digest` (`read`), `PUT /api/v1/settings/digest` | the digest schedule: `weekday`, `hour`, `revision` |

## Configuration
Channels can also live in the `notifications:` section (see `config.example.yaml`), for installations managed as code. Their credentials are always read from files at startup, and a missing or invalid file stops the service with one line naming the channel.

| Key | Applies to | Meaning |
|---|---|---|
| `name`, `kind` | all | `webhook`, `teams`, `slack`, `email` or `syslog` |
| `sites` | all | only these sites (default: all) |
| `changes` | all | `level`, `confidence`, `exception` (default: all three) |
| `min_level` | all | only level changes that reach or leave this level or above (default 1) |
| `include_personal_data` | all | send addresses and usernames (default false) |
| `digest` | all but syslog | receive the weekly digest (default false); the schedule is the top-level `digest:` section |
| `url` or `url_file` | webhook | `https` only, unless `allow_http: true` for a receiver on your own network |
| `secret_file` | webhook | the HMAC key, at least 16 characters |
| `url_file` | teams, slack | the webhook URL, which works as a password, so never inline |
| `to`, `smtp` | email | recipients; relay `host`, `port`, `security` (`starttls`, `tls`, `none`), `username` with `password_file`, `sender` |
| `syslog` | syslog | `host`; `transport` (`tcp`, `tls`, `udp`; default `tcp`); `port` (default 514, 6514 for TLS); `format` (`cef` or `json`, default `cef`); `facility` (default 13, log audit); `hostname` (default: the system's); `ca_file` (TLS with a private CA) |
| `timeout_s` | all | per attempt (default 10 s, SMTP 20 s) |

`seetact notify list` shows the channels, from the configuration file and from the Settings page, with their origin. `seetact notify test NAME` sends a test message at once and prints the result.

**Microsoft Teams.** Office 365 connectors were retired in 2026. Create a webhook with the Workflows app ("When a Teams webhook request is received", then post the card to a channel). seetact sends an Adaptive Card (version 1.4) wrapped in a `message`.

**Slack.** Create an incoming webhook for the channel.

## Syslog for a SIEM
A `syslog` channel sends each change as one RFC 5424 message, so a SIEM can archive and correlate the alert level with everything else it holds (ADR 0013). For bulk data (events, the input log, the evidence chain), use [`seetact export`](export.md).

- **Transport.** `tcp` and `tls` frame messages by octet counting (RFC 6587) and report a failure like any other channel, so the outbox retries. `udp` cannot know whether a message arrived: a lost datagram is not retried, and a message is cut at 2048 bytes. Prefer `tls`.
- **Header.** `<PRI>1 TIMESTAMP HOSTNAME teufelsberg - DELIVERY_ID - MESSAGE`. The priority combines `facility` with a severity from the level: level 5 critical, 4 error, 3 warning, 2 notice, 1 informational; a degraded or unknown confidence is a warning. The delivery id is the same on every retry.
- **CEF** (`format: cef`): `CEF:0|Teufelsberg|seetact|VERSION|TYPE|NAME|SEVERITY|EXTENSION`.
  - The type is `level_changed`, `confidence_changed`, `exception_changed`, `self_signal`, `action_waiting`, `action_taken` or `test`. The CEF severity is twice the level; an exception change is 3, an action on seetact itself 7 (syslog severity warning), with its sites in `cs3`; an action seetact takes or is about to take on its own is 7, with the action in `cs3` and the target's alias in `cs4`.
  - The extension holds `rt` (time, ms), `cs1` site, `msg` reason, `cs2` reason template, `cn1`/`cn2` level from and to, `cs3` confidence, `cs4` triggers or stale sources, and `request` (the history link).
  - Values are escaped as CEF requires, so ingested text cannot add fields.
- **JSON** (`format: json`): the message is the notification document itself (`teufelsberg.notification/1`).

## Verifying the webhook signature
Every webhook request carries:
- `X-Teufelsberg-Timestamp`: Unix seconds;
- `X-Teufelsberg-Delivery`: the delivery id, the same on every retry, so a receiver can drop duplicates;
- `X-Teufelsberg-Signature`: `v1=` followed by the hex HMAC-SHA256 of `timestamp + "." + body`, computed with the shared key.

A receiver should check the signature over the raw body, reject timestamps older than a few minutes, and compare in constant time:

```python
import hashlib, hmac, time

def verify(headers, body: bytes, key: bytes, tolerance_s: int = 300) -> bool:
    ts = headers["X-Teufelsberg-Timestamp"]
    if abs(time.time() - int(ts)) > tolerance_s:
        return False
    expected = "v1=" + hmac.new(key, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(headers["X-Teufelsberg-Signature"], expected)
```

The body is JSON with the schema `teufelsberg.notification/1`:

```json
{
  "schema": "teufelsberg.notification/1",
  "id": "the delivery id",
  "type": "level_changed",
  "site": "default",
  "at": "2026-11-24T09:00:00+00:00",
  "timezone": "Europe/Rome",
  "observe_only": true,
  "level": {"from": 2, "to": 4},
  "confidence": "ok",
  "reason": {"template": "level.rise.trigger", "text": "The level rose from 2 to 4 because someone touched a decoy."},
  "triggers": ["deception.interaction"],
  "contributions": [{"source": "canary", "class": "deception", "dimension": "evidence", "entity": "nas-backup", "score": 41.2}],
  "link": "https://seetact.example.com/history?site=default",
  "guide": {"id": "guide.level.4", "title": "Level 4, an attack is likely under way", "first": ["Open the Overview and read why the level rose; each reason links to its events.", "…"], "call": [{"role": "msp", "label": "Managed service provider", "contacts": []}], "link": "https://seetact.example.com/guides/guide.level.4?site=default"}
}
```

A confidence change has `"type": "confidence_changed"`, `level.current`, `previous_confidence` and `stale_sources`. A scoped exception that was added, renewed, removed or expired (ADR 0038) has `"type": "exception_changed"` and an `exception` object with `action`, `source`, `types`, `target`, `expires_at` and `actor` (null unless the channel includes personal data). An action on seetact itself (ADR 0065) has `"type": "self_signal"`, `signal` (its event type, such as `seetact.signin.failures`), `sites` (every site of the channel it concerns; `site` is the first) and `link` to the event page. When seetact acts on its own inside an autonomy envelope (ADR 0048, [response](response.md#autonomy-experimental)), every channel serving the site gets the message, whatever changes it chose, so that a person can undo it. `"type": "action_waiting"` is sent at once in the *after a delay* mode, and `"type": "action_taken"` after the action. Both have `"observe_only": false`, an `action` object with `id`, `target` (the alias, never the address), `auto_at` and `duration_s`, and `link` to the case. A reminder on a case from a first-party module ([regulatory workflow](compliance.md)) has `"type": "case_reminder"`, a `reminder` object with `key` (such as `compliance.early_warning.due_soon`) and `case_id`, the sentence in `reason.text` and `link` to the case; it goes to every channel serving the site except syslog. A test message has `"type": "test"`. `at` is always UTC; `timezone` is the site's time zone (empty when the site sets none), and the messages written for people (email, Teams, Slack, text) give the time there with UTC beside it, for example `2026-11-24 10:00 CET (09:00 UTC)`. New fields may be added within the same schema version, so receivers should ignore fields they do not know.
