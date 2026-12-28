### Changed
- Episodes group events by when they happened, not by when they arrived: a tool that delivers late no longer splits one visit in two, and two visits delivered together stay two (ADR 0037).
- An episode says which tools saw it and what each says became of it, for example *Seen by 2 tools: opnsense saw it, crowdsec blocked it*. It reads *blocked* when every tool that could stop it did, whatever a watching tool saw.
- An intrusion detection source that only watches says *seen* on events and episodes, no longer *not blocked*. In the API, `outcome` has the new value `seen`; episodes add `seen_by`, and their events `happened_at` when they arrived late.
- On a phone, the time and the severity of an episode share a line and no longer cover its words.
