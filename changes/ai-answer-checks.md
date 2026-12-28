### Fixed — AI answers checked more precisely
- The *Note* "The summary does not match the hypothesis" no longer appears when a harmless report uses "targeted" as a verb ("the event targeted a proxy default host"); it still does for "a targeted attack" or "an intrusion attempt".
- `related_actors` puts the addresses of the actor's own network in a `same_network` block, apart from the addresses of any network with the same types or targets; a model had read the network's name beside those counts as theirs.
- A new *Note*, `network_claim`: a triage or report that says other addresses share the actor's network when seetact found none.
- An investigation's next steps say what to do and where, never only to review or monitor a page, and may be none.
- Aliases on the episode page are listed one per line.
