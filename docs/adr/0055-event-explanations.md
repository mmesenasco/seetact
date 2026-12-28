# ADR 0055 — What an event means: composed from data, never written per signature

- Status: Accepted
- Date: 2026-12-09
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Relates to: [ADR 0013](0013-product-boundaries.md), [ADR 0021](0021-core-feeds.md), [ADR 0023](0023-third-party-data-and-byo-key.md), [ADR 0043](0043-response-guides.md), [ADR 0047](0047-ai-triage.md)

## Context
An event names a scenario, a rule or a signature (`crowdsecurity/http-cve-probing`, `ET SCAN Sqlmap SQL Injection Scan`). That says something only to someone who knows the source's catalogue. A small organisation needs a sentence: what was tried, whether it got through, how much it matters. Thousands of signatures change every week, so text written per signature cannot be kept up to date.

## Decision
1. **Composed, not written per signature.** The event page shows *What it means*, built from what the event already carries:
   - the source's own words: the IDS rule and its class, the FortiGate signature and the vendor link the firewall writes, the Wazuh rule description, the CrowdSec scenario name, with ATT&CK tactics in words;
   - seetact's own facts: whether it was blocked (or that this is not known), the indicator lists that name the address, the CVE the event names;
   - sentences kept in the repository for **closed sets only**: one per event category, one per OpenCanary action, one per Microsoft 365 event type of the plugin. Tests keep each set complete.
2. **Two parts:** what happened, and what it means for you. Words from a source are labelled as theirs.
3. **It never breaks.** Every part is optional. A part whose data is missing, of the wrong shape or that raises is left out, and the category's sentence is always there. Text from a source is third-party input: control characters removed, cut short, escaped by the template. A link is kept only when it is https, on the vendor's own host, without credentials.
4. **No people, no addresses** in the sentences: the page shows them next to the explanation, under their own rules (ADR 0012, ADR 0034).
5. **It never changes the level or the confidence**, and it uses no AI. The AI triage may explain an episode in context (ADR 0047), but this explanation is always present without it.
6. Data that needs a feed comes in steps, each one optional for the rest: CVE details from the core feeds already present (EUVD, KEV, EPSS, the inventory match), then CrowdSec's public scenario catalogue as a core feed, under its own decision once its licence is confirmed (ADR 0021, ADR 0023).

## Consequences
- Every event has an explanation from day one, even from a source seetact has no words for.
- New sentences are added for closed sets only; anything else comes from a catalogue that its publisher maintains.
- The explanation can be shown elsewhere later (the live display, notifications) from the same function.
