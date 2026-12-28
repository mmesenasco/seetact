### Fixed — the AI draft of a case report names who blocked, and when it happened
- The draft's input says which tools reported the activity and which blocked it (`reported_by`, `blocked_by`, by product name), and tells the time of the activity apart from the time the case was opened: a draft had written "blocked by seetact" for a block of CrowdSec, and the opening time as the time of detection.
- `facts` of `GET /api/v1/cases/{id}/report` give the same two lists for each episode.
