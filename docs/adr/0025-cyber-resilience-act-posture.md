# ADR 0025 — Cyber Resilience Act posture

- Status: Accepted
- Date: 2026-11-24
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Relates to: ADR 0010, 0012, 0013, 0024

## Context
The Cyber Resilience Act (Regulation (EU) 2024/2847) applies to products with digital elements placed on the EU market, including software sold commercially. Its main obligations (Annex I essential requirements, vulnerability handling) apply from 11 December 2027; the reporting of actively exploited vulnerabilities and severe incidents (Art. 14) already applies from 11 September 2026. Annex III lists **important products**:
- **Class I** includes security information and event management (SIEM) systems and network management systems; conformity can be self-assessed when harmonised standards are applied.
- **Class II** includes firewalls and intrusion detection and prevention systems, and needs third-party assessment.

Implementing Regulation (EU) 2025/2392 gives the technical descriptions and classifies by **core functionality**. Its own example: SOAR software that can perform SIEM functions is generally not a SIEM.

Teufelsberg collects and correlates security events and computes a level from them. ADR 0013 also says it is "not a SIEM", meaning not a log platform. The two statements must not be confused.

## Decision
- **Development follows the CRA from now on**, whatever the final classification: security by design and by default, Annex I requirements and Annex I Part II vulnerability handling, aiming at the harmonised standards as they are published.
- **Assessed classification: important product, Class I.** The core functionality is collecting and correlating security events to support decisions (the SIEM category), not log management (ADR 0013 keeps that boundary), and not detection on raw traffic.
- **Design constraints that keep the product out of Class II:**
  - **Detection is delegated** to external engines (Suricata, Wazuh, CrowdSec, OpenCanary). Teufelsberg correlates their findings (ADR 0019); it does not inspect traffic to detect intrusions.
  - **Passive discovery stays an inventory function** (ADR 0027): it describes assets and never raises intrusion alerts by itself.
  - **Blocking is performed by the user's firewall** on approval (ADR 0007), through its own interfaces or a published list. Teufelsberg never filters traffic itself.
- **Obligations adopted now:**
  - secure defaults: no default credentials, an enforced first-admin password, authentication on every endpoint (ADR 0011, already in place);
  - an SBOM for every image (CI, ADR 0010, in place);
  - signed release artefacts;
  - a published vulnerability disclosure policy (`SECURITY.md`) and a security contact before the first public release;
  - a declared support period per release line;
  - security updates kept separate from feature updates where practical;
  - a vulnerability-handling and Art. 14 reporting procedure ready before anything is placed on the market.
- **Wording:** in documentation and marketing, describe functions ("correlates security events from the tools you have"), never a conformity outcome until a conformity assessment has been done. This follows the same rule as ADR 0016 point 2.

## Kept under review
As the Commission's guidance and the harmonised standards are published, the project reviews:
1. the classification against Implementing Regulation 2025/2392's core-functionality test, including the effect of passive discovery and approved blocking;
2. the role of the publisher of the AGPL Community Edition next to the commercial edition (open-source steward or manufacturer);
3. how a managed service, if offered, sits between the CRA and NIS2;
4. the support period and update obligations for self-hosted installations that the user controls.

## Consequences
- Some work is pulled forward (disclosure policy, signing, support period). Built in from the start, it needs no retrofit.
- The classification shapes features. A change that makes Teufelsberg itself detect intrusions or filter traffic is a classification change, and needs a new ADR.
- If the review above points elsewhere, a new ADR supersedes this one. The engineering obligations above remain good practice regardless.
