### Changed — the alert level says how far someone got
- **Attempts from outside no longer raise the level.** Scans, generic exploits and failed sign-ins from the internet are shown and counted, not scored, however many there are and however many tools see them. What happens inside counts as before, and so do the triggers (ADR 0076).
- **What several tools saw is counted once.** Connecting a tool that watches the same traffic no longer raises the level. Level 4 asks for two different facts on one machine, not for two tools.
- *History* says what weighs on the level and how many attempts were not scored.
- **When you upgrade,** the level does not jump: it goes on from where it is and comes down one level at a time, with the usual waits. The audit log records the change (`level.count_changed`). To keep the previous count, set `count: sources` in a copy of the engine configuration (`engine.rules_file`).
