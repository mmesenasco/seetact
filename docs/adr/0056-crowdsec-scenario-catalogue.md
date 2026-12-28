# ADR 0056 — CrowdSec's scenario catalogue explains CrowdSec events

- Status: Accepted
- Date: 2026-12-09
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Relates to: [ADR 0010](0010-licensing-and-dependencies.md), [ADR 0021](0021-core-feeds.md), [ADR 0023](0023-third-party-data-and-byo-key.md), [ADR 0041](0041-live-display.md), [ADR 0055](0055-event-explanations.md)

## Context
A CrowdSec event carries only the scenario's name (`crowdsecurity/http-cve-probing`). CrowdSec publishes, for every scenario of its hub, a label, a description, ATT&CK techniques and the CVEs it is about, as one JSON file. The hub is under the MIT licence (`LICENSE` of github.com/crowdsecurity/hub, checked on 2026-12-09), so the data can be redistributed with the notice.

## Decision
1. **A core service, not a source.** Like geolocation (ADR 0041, amended), the catalogue belongs to the whole installation and never counts towards a site's confidence or the level. It has no options and needs no key.
2. **A copy in the package.** An extract (label, description, ATT&CK tactics, CVEs per scenario) ships in `teufelsberg/data/crowdsec_scenarios.json.gz`, built by `scripts/crowdsec_scenarios.py`, with the MIT text and a row in `THIRD-PARTY-NOTICES.md`. Explanations work offline from the first start.
3. **Refreshed while CrowdSec is connected.** Once a day, and only while at least one CrowdSec source exists, seetact downloads the catalogue from `hub-cdn.crowdsec.net` (https, at most 8 MB) into the data directory. A download that fails, is too large or does not look like the catalogue keeps the copy in use; a copy on disk that cannot be read gives way to the one in the package.
4. **Third-party text.** Labels and descriptions are cleaned of control characters, cut to 120 and 400 characters, escaped by the template and labelled as "CrowdSec's scenario catalogue" on the page. An entry is used only for the scenario of the same name.
5. **What it adds to *What it means*:** the label and description of the scenario, its ATT&CK tactics in words, and the CVE it is about when the event does not name one, which then gets the CVE details of ADR 0055.

## Consequences
- CrowdSec events, most of a typical installation's traffic, read in words.
- One more outbound request a day while CrowdSec is connected; none otherwise.
- The tactics could later feed the live display's kill chain for CrowdSec (today "not watched"); not part of this decision.
