# ADR 0001 — Record architecture decisions

- Status: Accepted
- Date: 2026-11-18
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amended: 2026-11-25, every ADR names its decision-makers

## Context
seetact is a security product: whoever runs, audits or extends it must be able to see why it works the way it does. Decisions stay traceable only when they are written down next to the code.

## Decision
Architecturally significant decisions are recorded as ADRs in `docs/adr/`, numbered sequentially, in English. An accepted ADR is not edited in substance; a new ADR supersedes it. `docs/development.md` points to this directory so every change starts from the recorded decisions. Every ADR names its **decision-makers** in its header: the people who took the decision. Drafting may be AI-assisted; the decision never is.

## Consequences
- Anyone can reconstruct why the code looks the way it does.
- Changing direction costs one short document, which is intentional friction.
