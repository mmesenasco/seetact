### Added
- One machine, one name: a device can list the other host names and addresses it answers to, and the sites it serves from behind a reverse proxy (ADR 0053). Episodes, neighbours, *Is it a real problem?*, the device's page and the AI checks then read them as one machine; the list says *on Reverse proxy (192.0.2.10, cloud.example.org)*. Events, correlation rules and the level do not change.
- The inventory asks *Is it the same machine?* when several outside addresses reached a name and a device together, as two tools saw it. A person confirms or refuses; nothing is linked by itself.
- API: `other_names` and `serves` on devices, also in `sites[].devices`; `machines` and `served_by` on episodes; `GET /api/v1/asset-names/proposals` and `POST /api/v1/asset-names/refused`.

### Changed
- *Seen by* names tools that say the same together, and is shorter when none says whether it was stopped.
