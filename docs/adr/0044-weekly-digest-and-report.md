# ADR 0044 — Weekly digest and printable report

- Status: Accepted
- Date: 2026-11-29
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Relates to: [ADR 0012](0012-evidence-integrity-and-personal-data.md), [ADR 0016](0016-commercial-stance-deferred.md), [ADR 0028](0028-business-grade-outputs.md), [ADR 0043](0043-response-guides.md)

## Context
seetact speaks when something changes: a level, the confidence, an exception (ADR 0028). Between changes it is silent. A quiet week leaves the person in charge without an answer to "is everything fine, and is everything watched?". The management of an SME, or the client of an MSP, also wants a periodic page they can read and keep. Today both need someone to open the web UI and read the History.

## Decision
1. **One summary of a period, per site.**
   - `GET /api/v1/sites/{site}/summary?from=&to=` (scope `read`) holds:
     - the level over the period: the highest per day, and how long it stayed at 3 or above;
     - the most severe episodes and the correlations that fired;
     - coverage: the sources that went silent and for how long, and the rules waiting for a source (blind spots);
     - what to do: devices to classify, exceptions expiring, exploited vulnerabilities that match the inventory;
     - the comparison with the previous period of the same length.
   - Both outputs below are built from this summary only, so they say the same thing.
2. **Silence comes first.**
   - When sources were silent during the period, the summary says so before any number. The first sentence of the digest and of the report reflects it ("A quiet week, but the firewall was silent for two days").
   - A period without data never reads as a calm one.
3. **The weekly digest is a notification.**
   - It is sent once a week, on a weekday and at an hour of the site's own time zone (site profile; UTC when none is set). The default is Monday at 08:00. The schedule is set in the configuration or in Settings.
   - It goes through the notification outbox (ADR 0028), so a receiver that is down delays the digest but never loses it.
   - Each channel opts in with `digest: true`. Existing channels do not start receiving digests after an upgrade. Syslog channels never receive one: a SIEM gets events, not summaries.
   - Email carries the full digest. Teams and Slack carry the opening sentence, the key numbers, "what to look at this week" and a link. The webhook carries the summary as JSON with `"type": "weekly_digest"`.
   - Personal data follows the channel's `include_personal_data`, as for every notification.
   - A missed week (seetact was down) is sent when seetact starts again, once, marked as late.
4. **The report is a page made for printing.**
   - `/reports/{site}?from=&to=` (scope `read`) renders the summary for a period chosen by the reader. It has plain language, an SVG chart of the level, and print styles.
   - A PDF is made by the browser ("Print → Save as PDF"). seetact adds no PDF library and needs no network.
   - It carries the site's name and seetact's. An MSP's own name and logo come later, with the multi-client hub (ADR 0016).
   - It always says that seetact describes what it saw and does not certify compliance (ADR 0016).
5. **Personal data in the report only on request.**
   - By default the report holds no addresses or usernames: asset and service names, counts and trends only.
   - An admin can ask for a report that includes them, with an explicit option at the moment of printing. The request is written to the audit (who, which site, which period), and the page is marked "contains personal data" at the top of every printed page.
6. **Out of scope.**
   - Scheduled reports sent as attachments: the digest links to the report instead.
   - Comparisons across sites, which belong to the hub.
   - Any score that grades the organisation (ADR 0016: workflows, not outcomes).

## Consequences
- seetact says something every week even when nothing happened, and that something includes what it could not see.
- The summary API becomes the base for the hub's multi-site views later.
- The notification outbox gains a scheduled kind of message. Its retention and status rules (ADR 0028) apply unchanged.
- A report with personal data is a new way for them to leave seetact, as paper or a PDF. It is limited to admins, audited and marked on every page.
