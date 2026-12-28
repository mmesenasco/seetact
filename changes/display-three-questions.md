### Changed
- The live display leads with three questions: has anyone got in, is there something to look at, how many addresses are knocking. The number of hostile events, the share blocked and the correlation hits leave the top of the screen; what each source blocked is in its tooltip (ADR 0076).
- Amber on the map and in the feed means something to look at, no longer *not blocked*. A source that only watches says *seen*, and its rows join those of a tool that blocked the same attempt.
- `outcome` in the display's feed has a new value, `seen`; the summary adds `questions`, `new_sources` and `timeline.sources`.

### Added
- The live display marks when a source starts or stops reporting, and says for a week how many events come from a new one.
