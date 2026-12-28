# ADR 0054 — A list read after the fact marks events; it does not observe them again

- Status: Accepted
- Date: 2026-12-08
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: [ADR 0040](0040-ioc-feeds-and-peer.md), [ADR 0052](0052-threat-intelligence-exchange.md)
- Relates to: [ADR 0013](0013-product-boundaries.md), [ADR 0019](0019-correlation-engine.md), [ADR 0041](0041-live-display.md)

## Context
When an indicator source adds addresses, seetact looks for them in the last 7 days of events (ADR 0040). Until now every address found raised one `ioc.seen_before_listing` event, received at the moment of the read: at most 50, then one summary.

On the reference installation, adding IPsum filled *Events* with medium-severity episodes, one per address. Almost all were scanners that CrowdSec had already blocked. Three things went wrong:
- **The rule did not hold.** The guide says inbound activity from a listed address is marked, with no finding. The look-back created a finding for exactly that activity.
- **The display counted the same attacks twice.** In one hour the 24-hour hostile events rose to 71, the blocked share fell from 100 % to 56 % (a derived event has no outcome), and the hourly chart, the weekly rhythm, the map and the live feed showed old attacks as new ones, at the hour the list was read.
- **The original event stayed unmarked.** A CrowdSec event of the night did not say *listed*; only the new event did.

## Decision
1. **Inbound and unrelated sightings mark the events.** When a list read finds an address on an event of the last 7 days, and no internal host reached that address in that event (the address is the external actor, or a peer of an external actor), the stored event is marked as an arrival match would have marked it:
   - `ioc_match`, `ioc_feeds` (the feed added to those already there) and `ioc_on`;
   - plus `ioc_listed_at`, the time of the read, so the page can say the listing came later.

   No event is created, and the level does not change: inbound activity from a listed address was never a finding. At most 5000 events are marked per read; the rest stay as they are, and the read counts them.
2. **An internal host that reached a listed address is still a finding.** It raises one `ioc.seen_before_listing` event per address, as before (at most 50 per read, then one summary). The event carries `c2_connection` when the list names command-and-control servers. It is what `corr.ioc_seen_internally` and the guides act on.
3. **A derived event is not a new observation.** `ioc.seen_before_listing` and its summary restate something already stored, so they do not enter the live display's figures:
   - hostile events, addresses and the blocked share;
   - the hourly chart, the weekly rhythm and the map;
   - the live feed, as an attack.

   They stay in *Events*, in episodes, in correlation and in the level. The same holds for any later kind of event derived from stored ones.
4. **The source says what the look-back did.** Each read saves, in the source's state (ADR 0052), counts only:
   - how many earlier events it marked;
   - how many internal hosts had reached a listed address;
   - how many it left unmarked over the bound.

   The source page shows them, never an indicator.
5. **No summary event on a first read.** A count on the source page tells the same story without adding an event that every figure would then have to leave out.

## Consequences
- Adding a list no longer floods *Events* or the display. What it found is on the events where it happened, at the hour it happened.
- Marking changes stored event rows. These are not evidence (ADR 0012): the evidence chain holds audit, level and confidence changes, which stay untouched. The engine is not fed again: an inbound match never weighed on the level.
- The blocked share on the display now shows its unknown part next to it ("56 % blocked · 44 % unknown"). A fall caused by missing outcomes can then be told apart from attacks that got through.
