### Added
- The page of an event from an outside address says whether CrowdSec has an active ban on it now, bans from the community blocklist included. It needs the Local API address and bouncer key of the CrowdSec source. The outcome of the event does not change. `GET /api/v1/events/{id}/ban` returns the same.
