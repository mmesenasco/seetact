# ADR 0067 — seetact's own system log

- Status: Accepted
- Date: 2026-12-13
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Relates to: [ADR 0013](0013-product-boundaries.md), [ADR 0012](0012-evidence-integrity-and-personal-data.md), [ADR 0062](0062-roles-and-site-access.md)

## Context
seetact writes its logs as JSON on stdout. People who run it without a log collector see warnings and errors (a source that cannot be read, a model that fails, a database that is slow) only in the container's output, if at all. The Audit section (`/audit`) shows what people did and what the AI did; it lacks what seetact itself reported. ADR 0013 excludes general log storage, which concerns the logs of the systems seetact watches, not seetact's own.

## Decision
1. **seetact keeps its own warnings and errors** in a table, `system_log`, and shows them under Audit → *System log*. This is seetact's operation only. Nothing that a source sends, and no event, goes there. ADR 0013 is unchanged: seetact still does not store or search the logs of other systems.
2. **What is kept.** Records at WARNING and above from the seetact process: the time, level, logger, event code, the site when the record names one, and the record's fields.
   - Each string is capped at 300 characters, with at most 20 fields per record.
   - Of an exception, only its type and its last line are kept.
   - The keys that the stdout log already redacts as secret stay redacted.
3. **Personal data.** IP addresses in any text are replaced with `<ip>` before the record is stored. Logs must not carry usernames (docs/development.md, logging rules); the system log adds no path for them.
4. **Floods are aggregated, never dropped silently.** Records are written in batches every few seconds. Identical records (same level, logger, event and site) in one batch become one row with a count and the first and last time. Beyond 1,000 distinct records in one batch, the rest are counted in a single `system_log_overflow` row.
5. **Retention:** `retention.system_log_days`, 30 days by default (1–365), editable in Settings → Retention and privacy and deleted by the nightly retention run.
6. **Who sees it:** admins. An admin of all sites sees every record. An admin of some sites sees the records that name those sites (ADR 0062). API: `GET /api/v1/audit/system`.
7. **Not evidence.** The table is an operational log: it is not hash-chained, and retention deletes it like events. What people did stays in the audit chain (ADR 0012).
8. **stdout stays complete.** The JSON log on stdout is unchanged and remains the full record for a log collector.

## Consequences
- An admin sees seetact's own problems in the UI, without access to the host.
- A few writes every few seconds while seetact reports problems, and none when it is quiet.
- The sentinel and the watcher (ADR 0065) run apart and keep their own logs on stdout. Their alarms do not depend on this table.
