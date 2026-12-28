# ADR 0041 — Live display: a wall screen with its own token, a threat map and tactical panels

- Status: Accepted
- Date: 2026-11-27
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amended by [ADR 0076](0076-reach-and-visibility.md): what the display leads with
- Amends: [ADR 0011](0011-authentication.md), [ADR 0015](0015-token-scopes.md)
- Relates to: [ADR 0004](0004-deployment-targets.md), [ADR 0010](0010-licensing-and-dependencies.md), [ADR 0012](0012-evidence-integrity-and-personal-data.md), [ADR 0013](0013-product-boundaries.md), [ADR 0021](0021-core-feeds.md), [ADR 0023](0023-third-party-data-and-byo-key.md), [ADR 0040](0040-ioc-feeds-and-peer.md)

## Context
ADR 0013 makes a SOC display mode part of the product: a read-only, full-screen view for an always-on screen in an IT room or an MSP NOC. ADR 0015 lets a `read` token drive it. Two needs are not covered yet:
- **A screen that stays signed in.** User sessions expire after 30 idle minutes and 12 hours at most (ADR 0011), so a monitor drops to the login page overnight. A `read` token, on the other hand, can read every event through the API, which is more than a wall screen needs. Pasting a long token into a browser on a TV is also impractical.
- **What the screen shows.** The radar mockup (`/live`) gives no idea of where attacks come from, how many there are or how far they got. The agreed design (mockup "seetact — side navigation and live dashboard", 2026-11-27) shows a world map of hostile addresses and tactical panels instead. The map needs IP geolocation, which Teufelsberg does not have.

The display is for use inside the company, so it shows all the data the events hold, including addresses and cities. A version that can be shown to the public is a later, separate decision.

## Decision
1. **One live view at `/display`.**
   - Full screen, no navigation, auto-refreshing. Signed-in users reach it from the sidebar ("Live") with their session and the `read` scope. An unattended screen reaches it with a display token (point 2).
   - It is backed by `GET /api/v1/display/summary` (the whole picture, recomputed at most every 60 seconds per site and shared by all screens) and `GET /api/v1/display/feed?after=<cursor>` (new events, polled every 5 seconds). Both declare the `display` scope; `read` also satisfies them.
   - The radar mockup of `/live` is retired; `/live` redirects to `/display`.
2. **Display tokens: a new `display` scope (amends ADR 0015).**
   - ADR 0015 described display tokens as `read` tokens. They get their own scope instead: `display` reaches only `/display`, `/api/v1/display/*` and the static files, and nothing else, not even the event list. Scope failures are audited, as for any token.
   - An admin creates a display in Settings → Users and tokens → Displays, with a name (for example `wall-1`) and a site. A display belongs to one site (ADR 0004).
   - **A display token does not expire.** It ends only when an admin revokes it, in Settings or with `teufelsberg display revoke NAME`. The screen notices on its next poll, within 5 seconds, drops its token and goes back to the pairing screen.
   - The token is never shown to anyone. It is set on the screen's browser as a cookie (`HttpOnly`, `Secure`, `SameSite=Strict`, limited to the display paths) and stored hashed, like API tokens.
3. **Pairing with a code (amends ADR 0011).**
   - A browser that opens `/display` without credentials asks for pairing: `POST /display/pair` returns a short code (8 characters from an alphabet without look-alikes) and sets a random claim secret in a cookie. The code expires after 10 minutes.
   - An admin types the code in Settings → Displays and picks the display it belongs to. The form shows the address and browser of the screen that asked, so the admin confirms the right one.
   - The screen polls `GET /display/pair` with its claim secret. Once an admin has confirmed, it receives the display token cookie. The code alone is never enough: the claim secret stays in the screen's browser.
   - These two endpoints are the only anonymous ones besides `/healthz` and `/readyz`. They return no data. They are rate-limited per address, and the number of pending pairings is capped; requests over the cap are refused and counted, never queued without limit.
4. **Audit.** Creating, pairing and revoking a display are audit events with the admin and the display name. Use updates `last_used_at`; a new audit entry is written when the screen's address changes, not on every request. Addresses in the audit are vault tokens (ADR 0012).
5. **IP geolocation with DB-IP Lite, read when shown.**
   - A core feed `geoip` (ADR 0021) downloads the DB-IP "IP to City Lite" database (MMDB format, CC BY 4.0, monthly) into the data volume. It is open and redistributable, so it is preloaded and enabled by default (ADR 0023). An option selects the smaller "IP to Country Lite" edition for small devices. An air-gapped installation drops the file in place instead. A user may point the feed at their own MaxMind GeoLite2 file (same format, their account and licence).
   - The file is read with `maxminddb` (Apache-2.0, a new dependency approved by this ADR).
   - Addresses are geolocated when the display reads them and cached in memory only. The location is never stored with the event, so it follows the event's retention without anything to erase. Private, reserved and documentation ranges are not geolocated; internal hosts appear by name or address.
   - Every page that shows a location links to DB-IP.com ("IP geolocation by DB-IP"), as the licence requires. `THIRD-PARTY-NOTICES.md` lists the database and Natural Earth.
   - A failed or stale download keeps the last good file and degrades the feed's freshness, like any feed. Without any file, the map shows no countries and says so; the rest of the display still works.
6. **The map.**
   - Country shapes come from Natural Earth (public domain), projected once at build time (Equal Earth) and shipped as a static SVG. The server projects points with the same formulas, so the page needs no map library.
   - Inbound activity is teal: countries are shaded by **rank** in five classes, not by absolute counts. The 12 most active countries are always marked and the 6 strongest sources get an arc to the site. The map therefore looks the same whether there are ten events or ten thousand.
   - Outbound contacts to listed or C2 addresses (ADR 0040, `ioc_match` and `c2_connection` on an internal asset) are red dashed arcs, at most 6, with "+N more" beyond.
   - The site is an amber ring at the location an admin sets in Settings → Site (or the country's centre when none is set). It carries the count of known-exploited vulnerabilities on the site's inventory (KEV) and of decoys touched.
   - Motion is limited to drawing attention: a pulse along an arc when an event arrives (at most one every 2 seconds, bursts merged into one stronger pulse), a slow pulse on active C2 arcs, a single flash when the level changes. Nothing moves when the browser asks for reduced motion.
7. **The panels**, over a rolling 24 hours on `received_at`:
   - level and confidence, with counters (hostile events, distinct addresses, share blocked, correlation hits);
   - a live feed of the latest events: time, severity, type, actor address and country, target and port, blocked or not. Usernames never appear, and identity tokens are never resolved on the display;
   - the ATT&CK tactics reached, from each event's `attack_tactic` (set by the source or by a correlation rule), with a count of events that have none;
   - the level over 24 hours against events per hour, with the trigger of each change;
   - the most targeted internal assets and destination ports;
   - source health: a stale or silent source is shown as such.
   Events dismissed as tests or false positives (ADR 0030) and those under a scoped exception (ADR 0038) appear in the feed, marked, but do not count on the map or in the counters, exactly as they do not count for the level.
8. **Silence is not safety on the wall.** If the screen cannot refresh, it says since when its data is old and dims the level, instead of keeping the last picture as if it were current.

## Consequences
- A monitor can stay on indefinitely and still be cut off within seconds from Settings. A stolen display token reveals the site's live picture, including addresses, but cannot change anything or read the event history.
- The data volume grows by about 120 MB for the city database (a few MB with the country edition). The image does not grow.
- Display summaries are cached per site, so ten screens cost the same as one.
- The work lands in this order, one pull request each: the sidebar navigation (all pages, `ui-ia.md`); the `display` scope, displays and pairing; the `geoip` feed; the summary and feed APIs; the `/display` page with the map and panels.
- A public version (countries only, no addresses or internal names) needs its own decision, including what may leave the company.

## Amendment (2026-11-27): geolocation is a core service, not a source
Point 5 called `geoip` a core feed. Feeds are sources, and sources belong to a site and count towards its confidence. Geolocation is one file for the whole installation, and a failed download only changes what the map can draw. So `geoip` is a core service, like retention:
- configured in the `geoip:` section (`enabled`, `edition`, `file`, `check_interval_h`), on by default;
- checked once a day and downloaded once a month, the first check a minute after start; a month DB-IP has not published yet keeps last month's file without an error;
- its state (edition, month of the data, last check, last error) is shown in Settings → Displays and by `teufelsberg geoip status`; `teufelsberg geoip update` downloads at once;
- it never changes the level or the confidence. The live display says when it has no geolocation file, so an empty map is not read as a quiet one.
Everything else in point 5 stands.

## Amendment (2026-12-09): the map as background, and a polar picture per screen
From the UI review of December 2026:
- The world map is the page's background; the tiles float over it, and its zoom fits the places with events, the site and the addresses reached into the free area between the tiles. Below 1100 pixels wide the map is a tile again.
- Each paired screen shows either the **world map** or the **polar picture**: the site at the centre, north up, each marked country by its direction from the site and its distance on three rings (2,000 km, 6,000 km, farther). Both use the same marks and colours; colours that mean "hostile" appear only in this picture, never in the other tiles.
- The choice is a property of the display (`display.picture`, `map` by default), set by an administrator in Settings → Displays or with `PATCH /api/v1/displays/{name}` (`admin` scope), and audited as `display.picture_changed`. A screen cannot change it itself. A signed-in reader sees the map, and can preview the polar picture with `/display?picture=polar`.
- The polar picture reads the same summary as the map; no new data is collected or stored.
