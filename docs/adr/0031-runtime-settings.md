# ADR 0031 — Runtime settings and the Settings section

- Status: Accepted
- Date: 2026-11-24
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: [ADR 0004](0004-deployment-targets.md) (configuration: YAML and environment), `docs/design/ui-ia.md` (Sources moves under Settings)
- Amended: 2026-11-26, a site's domains are a runtime setting (see "Amendment: site domains"); 2026-12-01, notification channels and the digest schedule ([ADR 0045](0045-runtime-notification-channels.md))

## Context
Retention periods and pseudonymization (ADR 0012) are set only in the YAML today. Each organization decides how long it keeps security records and personal data, and the person who decides is usually not the one editing a Docker or Kubernetes configuration. The maintainer asked for these windows to be adjustable from the UI.

ADR 0020 solved the same problem for sources with two origins: `config` (YAML, read-only in the UI) and `runtime` (database). GitOps users and MSPs still want everything as code.

The UI has no Settings section yet. The connect wizard, tokens and retire/restore live under `/sources` next to source health, which is daily information.

## Decision
1. **Runtime settings follow the model of ADR 0020.**
   - **What qualifies:** a defined list of settings can be edited from the API and the UI and stored in the database (`setting` table: key, JSON value, revision, updated_at, updated_by).
   - **The first entries:** the retention periods (`events_days`, `raw_days`, `signals_days`, `pseudonymize_after_days`, `evidence_days`). Later entries will be added one by one, each in the PR that needs it (for example `server.public_url`, notification channels).
   - **Never in the database:** secrets, database and listener settings, and anything needed before the database is open.
2. **Precedence is explicit, never silent.**
   - A key set in the YAML or the environment is shown in the UI as *set in the configuration file*, and cannot be edited there.
   - A key not set there takes the database value, or the default.
   - The API returns the origin of every value: `config`, `runtime` or `default`.
3. **The values are validated, and the edit is audited.**
   - **Validation:** the same bounds and cross-checks as the YAML (for example, pseudonymization not after evidence deletion), plus an explicit lower bound for each key.
   - **Audit:** every change is an audit entry (`setting.changed`, old and new value, user).
   - **Shortening a retention period:** the page states what the next nightly run will delete, and the change needs a confirmation.
   - **Applies without a restart:** the retention job reads the current values on each run.
4. **No compliance claims** (ADR 0016). The page describes what each window does ("events are deleted after N days; after N days addresses in the evidence can no longer be resolved"). It never says which value is legally required.
5. **A Settings section** (`/settings`, admin scope, gear icon in the header), following the list in `docs/design/ui-ia.md`.
   - **Sources** moves there: `/settings/sources`, with the connect wizard, the source pages, tokens, retire and restore.
   - **Retention and privacy** is the first new page.
   - **Users and tokens**, **Notifications** (read-only until notification channels become runtime settings) and **Evidence integrity** (verify, chain heads, backup) follow.
   - **Source health stays in the daily view:** the Overview's *Needs attention* and each source's status remain visible to `read` users.
   - The old `/sources` URLs redirect, and the API paths do not change.

## Consequences
- Organizations set their own retention without touching the deployment. GitOps installations keep full control by setting the keys in YAML.
- One more table and one more audited action. The retention job reads settings at each run.
- The main navigation becomes Overview, Events, History and the Settings gear. Incidents and Responses join later (ui-ia.md).
- The same mechanism will later carry notification channels and other options, each added explicitly with its bounds.

## Amendment: site domains (2026-11-26)
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

A site's domains (ADR 0022, "requested host names") decide whether a host name a client asked for counts as one of the site's targets. They were set only in the YAML, so a person installing seetact had to edit a container's configuration and restart before CrowdSec's findings stopped counting made-up names as targets.

- **New entry:** `sites.<site>.domains`, the first setting **per site** and the first that is a **list**. Point 1 ("What qualifies") now covers both; the `setting` table is unchanged (the value was already JSON).
- **Precedence as in point 2:** domains in the YAML for that site are shown as *set in the configuration file* and cannot be edited; otherwise the database value applies, else none.
- **Validation:** the same as the YAML: lower case, Unicode names in their ASCII (IDNA) form, no addresses, no wildcards, no top-level domain alone, at most 50, duplicates removed. A domain already covered by another one in the list is kept and pointed out.
- **Concurrent edits:** a change carries the revision last read; a stale one is refused (409), so two people never overwrite each other.
- **Audit:** `setting.changed` on the site's chain, with the old and new lists and the user. The organization's own domains are not personal data and are kept in clear.
- **Applies without a restart, forward only:** sources whose targets come from requests use the new list for events received from then on; earlier events are not changed.
- **Suggestions:** the page proposes the valid domain names clients asked for most in the last 7 days. They are client-chosen text, attackers included: shown as data, added only when a person confirms each one, never by themselves.
- **API:** `GET /api/v1/sites/{site}/settings` and `GET …/settings/domain-suggestions` (scope `read`), `PUT …/settings/domains` with `{"domains": [...], "revision": N}` (scope `admin`). **Page:** Settings → Site (`/settings/site`).

