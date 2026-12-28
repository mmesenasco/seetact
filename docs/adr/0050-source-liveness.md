# ADR 0050: How seetact knows a source is alive

- Status: Accepted (amends 0006)
- Date: 2026-12-05
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

## Context
A source is `ok` while signs of life arrive within its expected freshness, and `stale` afterwards. For most push sources, the only sign of life is an event. A honeypot or a quiet CrowdSec sends nothing when nothing happens, so their windows are long: 7 days for OpenCanary, 24 hours for a webhook or syslog. After the upgrade to 0.1.0-rc9, CrowdSec and OpenCanary on the reference installation stopped sending because of a certificate they did not trust, and both still looked healthy for days. A source that is quiet because nothing happened must be told apart from a broken one in minutes, not days.

## Decision
1. **A heartbeat endpoint for push sources:** `POST /ingest/<source>/heartbeat`. It uses the same authentication as the source's ingest (its token or secret file, `allowed_ips`) and counts against the same request limit. The body is empty, up to 1 KB is accepted and ignored. It creates no event. It records the time of the beat and is a sign of life. The beat should run next to the tool and use the same address and certificate the tool uses, so it fails exactly when sending would. The setup page of every push source gives the command.
2. **`heartbeat_interval_s`** per source (from 1 minute to 1 day; a duration like `5m` is accepted). When it is set, only heartbeats keep the source `ok`: three intervals without one make it `stale`, even if events still arrive, and events alone do not bring it back. The source's expected freshness becomes three intervals. Without it, nothing changes: any sign of life counts, within the plugin's window.
3. **How seetact knows**, shown on each source's page, from the strongest to the weakest:
   - *heartbeat*: a beat every interval, as set;
   - *polling*: seetact fetches the source itself, so each successful poll is a sign of life;
   - *built-in signal*: seetact checks the tool on its own. A plugin declares it for the options that turn it on, for example CrowdSec with its LAPI address;
   - *every message*: a syslog source, where any message from an allowed device counts, events or not (statistics, traffic logs, rsyslog `MARK`);
   - *events only*: a push source that sends nothing else, so silence cannot be told apart from a failure. The page says **"liveness unknown"** and how to add a heartbeat.
4. **Silence stays visible.** The Overview counts the active push sources with *events only*, and the source list and page show "liveness unknown" next to their state. In this release this changes neither the state nor the confidence. Otherwise every installation would look degraded on its first day, before anyone could add a heartbeat. A later decision may weigh it once heartbeats exist for the common tools.
5. **Evidence:** status changes keep going to the site's evidence chain, with the reason (`no heartbeat for over N s`).

## Consequences
- A push source with a heartbeat goes `stale` within three intervals of breaking: 15 minutes with a 5-minute beat.
- A heartbeat proves that the path from the tool's host to seetact works, not that the tool itself runs. Where seetact can check the tool itself (CrowdSec's LAPI), that signal is stronger and is preferred in the guides.
- No new dependency. One new column (`source.last_heartbeat_at`).

## Amendment, 2026-12-06: a person may choose not to be warned
Some tools cannot send a heartbeat, and the owner accepts that. A per-source flag, `liveness_warning` (default `true`), lets a person stop the warning of point 4 for one source: the Overview no longer counts it, the list marks it "liveness unknown, not warned", and the page still states the kind of liveness and that the person chose not to be warned. Turning it off is a deliberate, audited change of the source's definition. It changes no state and no confidence: a source that stays silent past its window still turns `stale`, so silence still never reads as safe.
