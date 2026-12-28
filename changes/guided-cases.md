### Added — A case one step at a time
- The case page has four steps, *Assess*, *Contain*, *Verify* and *Close* (ADR 0075). The one the case is at is open, the others say in one line how they ended and who ended them.
- *Assess* answers every question about the case in one place, the AI roles' answers included, and asks the one only you can answer: did you expect this activity? A harmless or blocked activity ends there, with an outcome.
- The case keeps what seetact had answered when a person decided, without addresses.
- *I did it* records an action carried out by hand, and seetact looks again an hour later. *Look again* asks for a later look at any time. *Nothing to contain* says so.
- Notes and history are beside the steps, in one list.
- A discarded case can be opened again, as a draft.

### Changed
- *Start a case* on an episode's page makes a draft, no longer an open incident: the first step decides. `POST /api/v1/cases` still opens a case unless `state` says `draft`.
- A case can be opened again only if no other case that is not over holds one of its episodes.
- The regulatory panel shows once the case is an incident.
