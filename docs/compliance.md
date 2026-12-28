# Regulatory workflow (module `compliance`)

> seetact supports compliance; it does not guarantee it. Whether an incident is significant, and what is submitted to a CSIRT or an authority, are decisions of your organisation. seetact never submits these drafts.

The regulatory workflow helps with the staged reporting of significant incidents of NIS2 (Directive (EU) 2022/2555, Art. 23) on top of [cases](cases.md). It is a separable first-party module ([ADR 0016](adr/0016-commercial-stance-deferred.md), point 1; [ADR 0073](adr/0073-first-party-modules-and-the-regulatory-workflow.md)): the core never imports it.

## Turning it on
*Settings → Site → Regulatory workflow*, by an admin of the site. Off by default. The panel lists the national references (Italy: the NIS decree, D.Lgs. 138/2024, the ACN determinations and CSIRT Italia) as text and links. seetact applies none of their criteria.

## On a case
- **Potentially significant.** A person who can act on the site's cases (analyst or admin) marks the case on *Significance, deadlines and drafts*. That decision starts the clocks; seetact never makes it. The mark can be taken back; both are in the audit log.
- **Clocks.** They run from when the organisation became aware, as the case records it, or from the mark when the case does not record that (the page says which).

| Draft | Due |
|---|---|
| Early warning | 24 hours after the clocks start |
| Incident notification | 72 hours after the clocks start |
| Final report | one month after the notification as a person recorded submitting it; until then one month after the notification's deadline |

- **Reminders** go to every notification channel of the site (not syslog), once each: 6 hours before the early warning and the notification, 3 days before the final report, and when a deadline passes. A mark made after a deadline sends only that it passed. A recorded submission stops that stage's reminders.
- **Drafts.** Each of the three has the directive's fields in a generic form (organisation, contact, your reference; what is known; suspected malicious act; possible cross-border impact; initial assessment; indicators of compromise; detailed description; root cause; mitigation; cross-border impact). Until someone saves it, a draft is prefilled from the [case report](cases.md#the-case-report): its sections, the organisation's name from *Settings → Site*, and the outside addresses of the case as indicators. Print it, save it as PDF or download it as Markdown, and enter it in the authority's own form (in Italy, the ACN portal).
- **Record the submission.** Once your organisation has submitted a draft outside seetact, record when. seetact sends nothing itself.

Drafts may hold personal data (addresses among the indicators): printed pages and Markdown say so, and the rows leave with their case when retention removes it.

## API
| Route | Scope | |
|---|---|---|
| `GET /api/v1/sites/{site}/regulatory` | read | on or off, references, the limit above |
| `PUT /api/v1/sites/{site}/regulatory` | admin of the site | `enabled`, `revision` |
| `GET /api/v1/cases/{id}/regulatory` | read | the mark, where the clocks run from, each stage's deadline and state |
| `POST /api/v1/cases/{id}/regulatory/significance` | operate | `significant`, `revision` |
| `GET /api/v1/cases/{id}/regulatory/drafts/{kind}` | read | `early_warning`, `notification`, `final_report`: saved or prefilled |
| `PUT /api/v1/cases/{id}/regulatory/drafts/{kind}` | operate | `fields`, `revision` (409 when stale) |
| `POST /api/v1/cases/{id}/regulatory/drafts/{kind}/submitted` | operate | `at` (default now, never in the future) |

Audit: `compliance.site_changed`, `compliance.significance_marked`, `compliance.significance_cleared`, `compliance.draft_saved` (the draft and the names of the fields changed, never their text) and `compliance.draft_submitted`.
