# Period summary

The summary of a site over a period is the base of the weekly digest (`docs/notifications.md`) and of the printable report ([ADR 0044](adr/0044-weekly-digest-and-report.md)). It is computed when read, from what seetact already keeps; nothing new is stored.

## API
**`GET /api/v1/sites/{site}/summary?from=&to=`** (`read` scope, ADR 0015). `from` and `to` are ISO 8601 times; the period is `[from, to)`. By default it is the seven days before now; it is at most 92 days. A period that runs backwards, is too long or has a malformed time gives `422`; an unknown site gives `404`.

The answer holds no addresses or usernames. Each part:

- **`headline`**: the opening sentence, as `template`, `params` and the rendered `text`. When data was missing, the sentence says so first: a quiet week with a silent firewall never reads as a calm week (`summary.quiet_but_silent`, `summary.quiet_but_data_missing`, `summary.raised_but_silent`). Otherwise it is `summary.raised` (the level reached 3 or more) or `summary.quiet`; `summary.no_level` when no level was computed at all.
- **`silence`**: how long the confidence was not `ok` (`seconds`), and for each source named stale, how long (`sources`, longest first). A period with no confidence recorded counts as silent.
- **`level`**: the highest level of each day in the site's time zone (the site profile's `timezone`, UTC when it is not set), the highest overall, the level at the start and at the end, the time at 3 or more, and the time with no level known. A day with no level known has `max: null`, never 1.
- **`events`**: findings first received in the period (`received_at`): `total`, `high` (severity 70 or more) and `by_category`, without dismissed events or events an exception expected (ADR 0038), which are counted apart in `dismissed` and `expected`.
- **`top_findings`**: the five most severe, with source, category, type, severity and target. A target that is an address is left out (`null`); the actor is never included.
- **`correlations`**: the correlation rules that matched, read from the engine input log, with their title, number of hits, highest severity and the time of the last hit.
- **`coverage`**: rules waiting for a kind of source (they cannot fire, so their silence means nothing) and sources not reporting now.
- **`to_do`**: devices to classify, exceptions ending in the next 14 days, and vulnerabilities first matched in the period (KEV, EUVD, CSAF; the first import's matches are a baseline and not counted).
- **`trend`**: the same figures for the previous period of the same length (`previous`), each with `direction`: `up`, `down`, `same` or `unknown`.

## Printable report
**`/reports/{site}?from=&to=`** (`read` scope) shows the same summary as a page made for printing. `from` and `to` are dates in the site's time zone, both included; by default the last seven days, today included and summarised up to now; at most 92 days. Open it from **History → Printable report**.

- **Print or save as PDF** uses the browser's own print dialog: seetact adds no PDF library and needs no network. The page prints on A4 without the controls.
- The level chart shows the highest level of each day; a day with no level known is drawn hatched at full height, so it never looks calm.
- The report opens with what seetact could not see, then the level, the comparison with the previous period, the most severe findings, the patterns that matched and what to look at next. It ends by saying that seetact describes what it saw and does not certify compliance (ADR 0016).
- **Your organisation on the report.** *Settings → Site → Organisation on reports* takes the organisation's name (at most 120 characters) and a logo, and *Show on reports* puts them at the top of this report and of the [case report](cases.md#the-case-report); seetact then stays as a small *Prepared with seetact* line. Off by default. The logo is a PNG or a JPEG, at most 200 KB and 1,024 pixels a side, recognised by its header; SVG is refused, as it can carry script. It is kept in the database, so a backup holds it, and served only to people who read the site (`GET /api/v1/sites/{site}/branding/logo`, with `nosniff` and a sandbox policy). API: `GET /api/v1/sites/{site}/branding` (read; the name, whether reports show it, the logo's type, size and hash) and `PUT` (an admin of the site; `organisation`, `show_on_reports`, `logo` in base64, `remove_logo`, `revision`). The audit records `setting.branding_changed` with the fields changed and the logo's hash and size, never the file.
- **Personal data.** The report holds no addresses or usernames. An admin can choose **Include addresses**: the page is then requested with a CSRF-protected `POST`, the request is written to the audit log (`report.personal_data`: who, which site, which period; never the values), and the top of every printed page says that it contains personal data.
