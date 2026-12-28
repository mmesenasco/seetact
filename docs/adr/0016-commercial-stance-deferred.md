# ADR 0016 — Commercial stance (deferred)

- Status: Superseded by ADR 0024 (points 1–3 of the decision remain in force)
- Date: 2026-11-18
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Extends: ADR 0010

## Context

Whether Teufelsberg becomes open source, open core or a commercial product is decided once v0.1 runs stably and there is real signal (usage, requests, MSP interest). Some early choices can irrevocably narrow that decision space; this ADR records only the decisions that keep every option open, plus the rules on how the product is described. Extends ADR 0010.

## Decision

**The commercial decision is deferred.** The following hold from now on:

1. **Module boundaries.** The codebase is organized so that the potential closed surface can be separated without extraction work: `compliance/` (NIS2-specific helpers: Art. 23 clocks and reminders, per-country significance criteria data, report drafting), `hub/` (multi-site/MSP fleet features) and any future managed-service surface live in their own first-party packages.
   - **One-way dependency:** these modules may use the core's documented service interfaces (evidence writer, read models, incident API); the core (collectors, level engine, outputs, single-site UI, incident register) **never imports them**. Enforced by an import-boundary test, like ADR 0014's.
   - **Not the plugin boundary:** first-party modules are trusted code that must write evidence (ADR 0012), which ADR 0014 deliberately denies to plugins. They therefore use internal service interfaces, not `PluginContext`; the two boundaries stay distinct.
   - **The incident register stays in the core.** Declaring incidents, their timeline and the human incident manager are core SOC functions (ADR 0008, ISO/IEC 27035), useful with or without NIS2; only the regulation-specific layer on top of them is separable.
2. **No compliance promises.** Product naming, documentation, README, UI text and any future marketing describe workflows ("incident register with 24 h / 72 h / 1 month reminders", "draft early warning prefilled from collected data"), never outcomes ("NIS2 compliant", "makes you compliant"). ADR 0008's explicit limit ("supports compliance; does not guarantee it") is repeated in the docs of every compliance-related module. Significance judgements and submissions to CSIRTs or authorities always remain human decisions made in the product.
3. **Contribution and dependency posture** (already decided in ADR 0010, restated as permanent): CLA required for external contributions; shipped dependencies permissive only; project name treated as a trademark reserved by the maintainer, distinct from code copyright, regardless of the license chosen later.
4. **When the decision is taken**, it will be recorded in a new ADR superseding this one. In the meantime any feature request, issue or discussion implying a commercial choice is answered with "deferred, see ADR 0016" and, if worth tracking, filed as a "vNext candidate" issue — never implemented inside the core packages.

## Consequences

- Open source, open core and closed distribution all remain available without refactoring: separating later is a deletion of packages, not an extraction from the core.
- The core keeps a complete incident-handling workflow on its own; a separated `compliance/` package adds regulatory helpers on top, so no edition ships a crippled core.
- The deferred stance forbids shortcuts (a compliance helper hardwired into the engine would violate point 1 and is a review blocker).
- The wording rules in point 2 keep every description of the product accurate, whatever the edition.
