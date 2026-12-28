### Added — How a case ended
- Closing or discarding a case asks for an outcome from a list: harmless activity, attempt blocked, incident resolved, false alarm or duplicate (ADR 0075). The list of cases, the case report and *Seen before* on a later episode show it.

### Changed
- **API:** `POST /api/v1/cases/{id}/state` needs `outcome` to close or discard a case; `reason` is optional. A script that sends only `reason` gets 422.
- Opening a case again clears its outcome and its reason; the audit chain keeps both.
