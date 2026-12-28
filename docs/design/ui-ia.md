# UI information architecture

Status: Accepted (2026-11-18)
References: ADR 0002, 0008, 0013, 0015, 0016

This document fixes the structure of the user interface — sections, navigation, URLs — so that every release builds towards the same product. Visual design follows from it.

## Primary persona

**The IT person of a small business who is not a security specialist.** They check the tool a few times a day, must understand quickly whether something needs attention, and must be able to explain to their manager why. Optimizing for them first also serves MSP technicians and homelab users; the reverse is not true.

Consequences: plain language over jargon, every term explained in place, defaults that are safe without tuning.

## Usability principles

1. **Answer "are we OK?" first.** Level and confidence are visible on every page, in the top bar.
2. **Every number explains itself.** The level links to its explanation: contributing signals, rules, events.
3. **Silence is visible.** Stale sources and a degraded or unknown confidence are highlighted, never hidden (security rules of `docs/development.md`).
4. **Progressive disclosure.** Overview → site → event → raw data. Detail is one click away, not on the first screen.
5. **AI is not a section.** AI triage and investigation appear inside events and incidents where they are used; only connections and role assignment live in Settings (ADR 0009).
6. **Decisions work on a phone.** Overview, approvals and incident declaration are designed mobile-first; analysis views may assume a desktop.
7. **Plain language, translatable.** All user-facing text goes through the translation layer (see Internationalization).
8. **Explain where the word is.** A term that needs a sentence (level, confidence, evidence, edge detection, IoC, KEV, geolocation and so on) gets a small (i) beside it: the explanation shows on hover, keyboard focus or a tap. Texts live in one glossary (`web/glossary.py`, macro `m.info(key)`), as full translatable sentences short enough for a tooltip.

## Navigation

### Sidebar (every page)
The sections are a column on the left: the seetact mark, then Overview, Events, Cases (ADR 0071), History (and Live once the live display ships, ADR 0041), then **Settings as a collapsible group** listing its pages. The group opens by itself on a Settings page, and the current entry is marked. The observe-only line sits at the foot of the sidebar. Below 900 px the sidebar folds into a bar with a Menu button (no JavaScript). Tabs are used only inside a single page, never to switch between sections.

### Top bar (every page)
Where you are (section, then the Settings page) · site switcher (hidden when only one site exists) · level and confidence badge · approvals indicator (from v0.2) · user menu (profile at `/profile`: roles, password, other sessions, own API tokens; sign out).

### Main sections
| # | Section | URL | Content | Arrives |
|---|---------|-----|---------|---------|
| 1 | Overview | `/` | Level, confidence and why; recent changes; sources needing attention and actions on seetact itself in the last 7 days not yet dismissed (ADR 0065); counters for open incidents and pending approvals | v0.1 |
| 2 | Events | `/events`, `/events/{id}`, `/episodes/{event id}`, `/campaigns/{id}` | Filterable list, grouped by default into episodes and campaigns (a campaign, ADR 0077, is one row with its episodes inside; `?view=all` for every event; ADR 0037; `type=` filters one event type); detail with normalized fields, what it means (ADR 0055), *Seen before* (`/api/v1/events/{id}/precedents`, loaded after the page: the address's earlier events in 30 days, other addresses with the same type in 24 hours, earlier dismissals by reason and expected events of the type, when the type was last seen, and how long the source has sent events when that is under 30 days; counts and dates only, the same history the AI triage reads), signals produced, raw payload while retained; the episode page (any of its events names it) with its events and, once an AI connection exists, its AI triage labelled as AI-generated and an admin button to ask for one (`/api/v1/episodes/{event id}/triage`; ADR 0047); under a successful triage, its investigations: the checks as they run, each with its result as sent, then the report, and an admin *Investigate* button (`/api/v1/triages/{id}/investigation`, `/api/v1/episodes/{event id}/investigations`; ADR 0060) | v0.1, episode page v0.2, investigation v0.3 |
| 3 | History | `/history` | Level and confidence timeline, each change with its explanation | v0.1 |
| 3a | Audit | `/audit` | What was done on seetact and by whom: *Actions*, the audit log with filters by site, kind, person and period, "only what is worth a look", and for an admin of all sites a check of the hash chains (`docs/audit.md`); *AI* (`/audit/ai`: every triage, second opinion and investigation, who asked, model, conclusion, tokens and cost, with totals; analysts too, `GET /api/v1/audit/ai`); and *System log* (`/audit/system`: seetact's own warnings and errors, ADR 0067; admins, `GET /api/v1/audit/system`). Actions is for admins; an admin of some sites sees those sites only, an admin of all sites also the instance's records (sign-ins, settings). API `GET /api/v1/audit/actions` | v0.2 |
| 4 | Sources | `/settings/sources`, `/settings/sources/{name}` (moved under Settings, ADR 0031; health stays on the Overview) | Health, freshness, last event, per-integration setup guide, connect wizard, per-source settings (pause, freshness, heartbeat interval, merging, limits) and the tool's own options as the connect wizard asks them (credentials in their own panel; read-only for sources in the configuration file) | v0.1 (API in M2, page in M5) |
| 5 | Cases | `/cases`, `/cases/{id}` | The incident register as cases (ADR 0071, `docs/cases.md`): drafts, open, contained, closed, discarded; episodes, notes, manager; opened from an episode page (*Open a case*, *Add to …*); the `compliance/` module adds the NIS2 deadlines panel (ADR 0016) | v0.4 |
| 6 | Responses | `/responses` | Pending approvals, action history, action catalogue (ADR 0007) | v0.2 |

### Settings (`/settings/...`, the gear group in the sidebar; admin scope, except the Sources and Inventory pages, which `read` users can view)
Sources (connect, tokens, retire; ADR 0031; the list keeps the tools that report to seetact apart from the threat intelligence and vulnerability feeds, and each row, a link as a whole, says its state in words, its sign of life (a heartbeat, a read, a message) with the last event below it, and what it brought: events in the last 24 hours, or the addresses a list holds) · Site (`/settings/site`: the site's details, a name to show, an address and the map point, editable by admins; the incident contacts by role, which the response guides name (ADR 0043; each guide has a page, `/guides/{id}?site=`, linked from the event page, the level card from 3 up or when data is missing, episodes with a correlation, and Settings → Rules); the site's domains, with suggestions to confirm; `read` users can view; ADR 0031 amendment; networks to follow) · Sites and networks · Inventory (`/settings/inventory`: devices with zone, precision and criticality, declared products, CSV import; a page per product, `/settings/inventory/products/{id}`, with its KEV, EUVD and CSAF matches or why there are none, and a form to add (`/settings/inventory/products/new`) or change a product added here or imported, which suggests the names the catalogues use and, on request, CPEs from the NVD dictionary (ADR 0051); each KEV match says whether it is certain, probable or by name only; `read` users can view; ADR 0035) · Exceptions (`/settings/exceptions`: expected activity, renew and remove; added from an event page; `read` users can view; ADR 0038) · Rules (`/settings/rules`: each correlation rule, active or waiting for a kind of source; `read` users can view; testing stays on the command line) · AI (`/settings/ai`: connections from a preset or to another endpoint, with where inference runs, the monthly token budget and a test button; from the configuration file read-only; the ordered models of each role; admins only; ADR 0047) · Users (`/settings/users`: the people who sign in, their roles on every site and per site, identity, a new password, disable, erase; admins of all sites only; ADR 0062, `docs/users.md`) · Access (`/settings/access`: single sign-on with OpenID Connect, the redirect address to register, roles by group, a test; admins of all sites only; ADR 0063) · Displays (`/settings/displays`: pair a screen with its code, revoke; admins only; ADR 0041, `docs/display.md`) · Notifications (`/settings/notifications`: the channels, from the configuration file read-only and from this page, a test button, the weekly digest's schedule; admins only; ADR 0045) · Protecting seetact (`/settings/hardening`, planned: which of the protections in `docs/hardening.md` are in place on this instance, each with what it leaves uncovered and a link to its section; a protection seetact cannot see is shown as unknown, never as in place; admins of all sites only; API first, `GET /api/v1/hardening`) · Retention and privacy (runtime settings, ADR 0031) · Evidence integrity (backup; the chain check is on the Audit page) · Exports to SIEM (ADR 0013).

### Outside the navigation
- **Live display** `/display` ("Live" in the sidebar): full screen, no navigation; see `docs/display.md`. Threat map, live feed, ATT&CK tactics reached, level over 24 hours, most targeted assets, source health. Signed-in users open it from the sidebar ("Live"); a wall screen uses a display token paired with a code, which never expires until revoked (ADR 0013, 0041). `/live` redirects here.
- **Report** `/reports/{site}?from=&to=` (ADR 0044): the printable summary of a period, from `GET /api/v1/sites/{site}/summary` (`docs/summary.md`); linked from History. No navigation, print styles; an admin can include addresses (audited, marked on every page).
- **Login** `/login`.

## Product and demo
Every visual change is made in the product first (`app.css`, `display.css`, the templates); the public demo takes it from there, and only its own parts (the step bar, the sample-data notice, the welcome and password screens) live in its own files. The demo's touches of December 2026 are in the product: the brand texture (irregular radome facets, faint) at the right of the top bar and of the live display's head, left out when more contrast is asked; and the AI triage in its own colour (`--ai`, `--ai-text`, `--ai-line`), labelled, never a button (ADR 0047).

## Palette
Cool graphite with steps wide enough that a section never needs a box inside a box: page `--bg`, box `--surface`, raised and hover `--raised`, line `--line`, field border `--field-line`, field `--field-bg`. Three levels of text: main `--text`, help `--text-2` (14 px, at most two lines), meta `--muted` (13 px: times, counts, keys). One meaning per colour:
- the brand teal (`--link`) is the brand, the one main action of a section, focus, the chosen item and links, never a state;
- amber (`--attention`) only asks for action ("not blocked", a source that stopped, *Needs attention*); level 3 means the same;
- red (`--error`) only reports an error;
- OK, waiting rules and severities have no colour of their own: calm needs none;
- the level scale and the AI's colour (`--ai`, ADR 0047) are unchanged; level 1 written as text uses `--l1-text`.

`app.css` holds no colour outside `:root` (`tests/test_ui_foundation.py`). On the live display only the map, or the polar picture, uses colour for attackers; everything else there uses these greys.

## Type and buttons
A fixed scale: page title `--fs-title` (28 px, bold), section title `--fs-section` (18 px), one style for every section title; text and labels `--fs-text` (15 px); help `--fs-help` (14 px); meta `--fs-meta` (13 px). No rule sets another size (`tests/test_ui_foundation.py`); on a phone the page title is 24 px. The page title stands on the page, not in a box. Three kinds of button: the one main action of a section is filled (`button.primary`, `a.button`); a secondary one is outlined (`button.quiet`, `a.button.secondary`); a link-like one is text only (`.link-button`). Links are underlined only inside sentences. A choice among several ways (a kind of channel, an AI provider) is a card (`choice_card` in `macros.html`): an icon, the name, one line, two columns where they fit; never a filter chip.

A page is a sequence of sections (`.sec`): a title and one line, the body, parts split by a line (`.sec-part`), never a box in a box, and the section's main action at its foot (`.sec-foot`). A form is a set of rows (`.form-rows`): the label on the left, the field and its help on the right; on a phone they stack.

In a list row only the title wraps: times, counts, pills, tags, chips and states keep one line (`white-space: nowrap`, `.nowrap`), and no column beside the title has a fixed width.

The side menu folds to its icons on wide screens (*Collapse* at its foot, `sidebar.js`); the choice is kept in the browser, the names stay for screen readers and as tooltips, and the gear leads to Settings.

## Shapes
One radius for controls and boxes, `--radius` (4 px): buttons, fields, cards, rows with a hover, chips, pills and tags, so a filter has the same corners as the box around it. Tiny marks (bars, chart cells, swatches) use `--radius-mark` (2 px); round dots stay round. `tests/test_css_radius.py` refuses any other `border-radius` in `app.css`, `display.css` and `report.css`. A filter chip shows its count as a badge of its own; a zero count is quiet, and a warning colour appears only when there is something to count; the chosen chip has a light wash of the brand colour.

## API alignment

Every page is backed by an API endpoint under `/api/v1/` that mirrors its URL (`/api/v1/events`, `/api/v1/sources`, …) with the same scope (ADR 0015). Pages render server-side with HTMX, but display mode, monitoring systems (`/metrics`) and any future client reuse the same data. New features add the API first, then the page.

## Internationalization

English only for now, **translation-ready from the start**:
- Templates use Jinja's i18n extension (`{% trans %}`, `_()`); Python-side user-facing strings use `teufelsberg.i18n._`. Both are no-ops today (null translations).
- No user-facing text is built by concatenating fragments; full sentences with placeholders only.
- Dates, numbers and durations are formatted in one place, so locale-aware formatting can be added later.
- **Times are in the site's time zone** (Settings → Site): every time a page or a message shows is converted in one place, `web/localtime.py` (Jinja filters `stamp` and `utc`, globals `zone_abbr()` and `zone_name()`), with the zone's short name (17:19 CET) and UTC on hover. Without a site zone the pages say UTC. Stored data, the API, exports, the evidence chain and logs stay UTC, and so does the time base of the level and of correlation. No page code calls `strftime` or writes "UTC" after a time by hand; `tests/test_site_time_zone.py` checks it.
- Adding Italian later means extracting the catalogue and adding a translation, with no template rewrite. The extraction tooling (e.g. Babel, BSD-3) is added when the first translation is.

## Next steps
1. `GET /api/v1/sources` follows this structure.
2. Overview and Event detail were designed first ; the Overview's "Why level N" opens `/history#now`, the current explanation above the timeline. The real-time radar mockup (`/live`) is replaced by the live display of ADR 0041.
3. Sections 1–4 and the settings pages came with v0.1.
