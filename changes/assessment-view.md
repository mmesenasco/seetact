### Added — judge an episode on one page
- An episode's page has a panel, *Is it a real problem?*, with one line for each question and its details under it: what happened, who it is, seen before (earlier events and earlier cases of the address, with how they ended), on indicator lists, alone or in a group, does it concern you. The answers come from seetact's own data: no AI model, nothing sent out, no tokens. What seetact cannot tell is said, with the reason.
- `GET /api/v1/episodes/{event_id}/assessment` (scope `read`) gives the same answers.
