### Added — The case report inside the step Close
- The sections of the report are in the step *Close*, under the outcome. *Close the case* saves them and makes the report final; opening the case again makes it a draft again. A case can close without a report (ADR 0075).
- The step says while an AI model is drafting the empty sections, and when the draft is ready. What you are writing stays.

### Changed
- Saving a report from its page or from the case saves only the sections you changed. A draft by a model that arrives meanwhile no longer makes you write again.
- `POST /api/v1/cases/{id}/state` with an ending state makes a written report final.

### Fixed
- The tables of the case report and of the regulatory stages name their columns again on a phone, and the printable report fits its screen.
