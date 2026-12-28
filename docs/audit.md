# Audit

The **Audit** section (in the main menu) shows what was done on seetact and by whom. *Actions* and *System log* are for admins; *AI* is also for analysts.

## Actions
The audit log, newest first. Each line says in words what happened, who did it and on which site. Open a line to see how it was recorded and its details.

- **Who sees what.** An admin of all sites sees every record, including the instance's own: sign-ins, sign-in failures, settings, people and tokens. An admin of some sites sees the records of those sites only.
- **Filters.** Site, kind (sign-in, people and tokens, sources, settings, AI, inventory, decisions on alerts, data and keys, decoys and seetact), person (their login), and a period. *Only what is worth a look* keeps refused sign-ins and second factors, requests refused for lack of a permission, use of the emergency account or of a decoy, removed second factors, accounts or addresses shown in clear, restored backups and vault key changes.
- **Personal data.** The records never hold addresses or names in clear (ADR 0012): the details show their pseudonyms.
- **Check the records.** An admin of all sites can recompute every hash chain (audit, level and confidence changes) from this page. It is the same check as `seetact verify` and `GET /api/v1/evidence/verify`. A chain that does not match is named, with the first record that differs.

The API is `GET /api/v1/audit/actions` (scope `admin` on any site). It takes `site`, `group`, `actor`, `since`, `until` (dates), `notable`, `offset` and `limit` (at most 500). The answer has `actions` and `more`.

The records are kept for the evidence retention period (`evidence_days`, two years by default; Settings → Retention and privacy). This page only reads them and cannot change them.

## AI
`/audit/ai` lists every triage, second opinion and investigation, newest first. It shows those that ran by themselves and those a person asked for.

- **Each line** shows:
  - the kind, linked to its episode, where the model's full answer and what it saw are shown;
  - what it concluded and with what confidence;
  - a second opinion's verdict on the triage;
  - who asked for it, or that it ran by itself;
  - the model and connection;
  - the tokens and the estimated cost;
  - why it failed or did not run.
- **Totals.** Above the list: how many requests the filters select, how many failed, their tokens and their estimated cost. Costs appear only for connections with prices set.
- **Who sees what.** Analysts and admins, limited to the sites where they work. A viewer does not see it.
- **Filters.** Site, kind (triage, second opinion, investigation), how it started (on request, by itself), outcome (answered, failed, not run, running) and a period.

The API is `GET /api/v1/audit/ai` (scope `operate` on any site). It takes `site`, `role`, `trigger`, `status`, `since`, `until`, `offset` and `limit`. The answer has `requests`, `totals` and `more`. AI records are kept as long as events (`events_days`, 30 days by default); the audit log keeps a line for each, under Actions, for the evidence retention period.

## System log
`/audit/system` shows seetact's own warnings and errors (ADR 0067): a source it cannot read, a model that fails, a slow database, a notification that cannot be sent. Nothing a source sends is kept here; seetact does not store the logs of the systems it watches (ADR 0013).

- **What is kept.** Records at warning level and above, with their code, logger, site and fields.
  - IP addresses become `<ip>`, and secrets stay redacted as on standard output.
  - Each text is capped at 300 characters.
  - Of an exception, only its last line is kept.
- **Floods.** Records are written every few seconds. Identical records in that time are one line, showing how many times they occurred and since when. Beyond 1,000 different records at once, the rest are counted on a `system_log_overflow` line, never lost without a trace.
- **Who sees what.** Admins. An admin of all sites sees everything; an admin of some sites sees the records that name those sites.
- **Filters.** Site, level, the start of the code (`ai_`, `source_`) and a period.
- **How long.** `retention.system_log_days`, 30 days by default (1–365), in Settings → Retention and privacy.
- **The full log**, with informational records, is still on seetact's standard output, as JSON, for a log collector.

The API is `GET /api/v1/audit/system` (scope `admin` on any site). It takes `site`, `level` (`warning`, `error`, `critical`), `code`, `since`, `until`, `offset` and `limit`. The answer has `records` and `more`.
