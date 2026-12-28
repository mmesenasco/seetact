### Changed
- An IDS alert that a public address list set off when one of your devices opened the connection reads *Contact with a listed address*, with severity 20, instead of an attack by that device. It weighs more when one of your own indicator lists names the address too.
- The event's page says whether your own indicator lists name the address, and the episode's page how many of your devices did the same and whose networks they reached.
- The AI triage reads which side such a rule names, and can answer *ordinary traffic*.
- An alert of the same rules on an address that knocked reads *Listed address*, instead of *Reputation*.

### Fixed
- *On indicator lists*, on the page of an episode whose actor is one of your devices, looked up the device's own address, which no list can name. It looks up the outside addresses the device reached.
