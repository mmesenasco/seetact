# ADR 0073 — First-party modules and the regulatory workflow

- Status: Accepted
- Date: 2026-12-16
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Implements: [ADR 0016](0016-commercial-stance-deferred.md), point 1 (module boundaries), for `compliance/`
- Relates to: [ADR 0008](0008-soc-roles-and-eu-alignment.md), [ADR 0012](0012-evidence-integrity-and-personal-data.md), [ADR 0014](0014-plugin-api-boundary.md), [ADR 0015](0015-token-scopes.md), [ADR 0044](0044-weekly-digest-and-report.md), [ADR 0062](0062-roles-and-site-access.md), [ADR 0071](0071-cases-and-ai-role-orchestration.md)

## Context
ADR 0016 keeps NIS2-specific helpers in their own package, which the core never imports, so that the package can be separated by deleting it. ADR 0008 asks for the 24 h / 72 h / one-month clocks with reminders and for drafts prefilled from collected data, with no automatic submission and no promise of an outcome. There was no way yet for such a package to add pages, a panel on a core page or a periodic task without the core importing it.

## Decision
1. **Entry points, not imports.** A first-party module registers itself in the entry-point group `teufelsberg.modules`. The core (`teufelsberg.modules`) finds the installed modules and speaks to them only through a small protocol:
   - API and page routers;
   - a panel on the case page and one in *Settings → Site* (a template and its context);
   - a periodic task, paced and stopped like the core's loops;
   - templates in a folder of their own, searched after the core's, so a module cannot replace a core template.
   A module that fails to load is logged and skipped: the core works without it. A test checks that no core file names `teufelsberg.compliance`.
2. **Trusted code, not a plugin.** Modules are first-party: they use the core's services (sessions, the evidence writer, the notifier's outbox, the case report) directly. ADR 0014's `PluginContext` boundary is for third-party plugins and stays as it is.
3. **Tables in the one migration chain.** A module's tables use the core's `Base`, and their migrations are in the core's chain, so there is one schema history. Without the module they stay empty. Rows about a case name it without a foreign key: the core can delete a case (retention) without knowing the module, and the module's loop removes the rows whose case is gone.
4. **The regulatory workflow (`compliance`).**
   - Off by default, turned on per site by an admin of that site.
   - A person who can act on the site's cases (analyst or admin) marks a case *potentially significant*. That human decision starts the clocks; seetact never computes significance. The clocks run from when the organisation became aware, or from the mark when the case does not record that.
   - Deadlines (Art. 23(4)): early warning 24 h; notification 72 h; final report one month after the notification as recorded submitted, until then one month after the notification's deadline, so a reminder is never late.
   - Reminders once each, to the site's channels (not syslog), as a generic core notification type `case_reminder`: 6 h before the first two deadlines, 3 days before the third, and when a deadline passes.
   - Three drafts with the directive's fields in a generic form, prefilled from the case report, editable, printable and exportable as Markdown, marked as possibly holding personal data.
   - **Never submitted.** A person records when they submitted a draft outside seetact; that stage's reminders stop.
   - National references (Italy first) are a versioned data file of titles and links. No criterion is applied by code.
   - Every page says that seetact supports compliance and does not guarantee it; nothing says "compliant" (a test checks the module and its docs).
5. **Audit.** Every change is audited with keys, times and the names of the fields changed, never a draft's text (ADR 0012).

## Consequences
- Separating `compliance/` later is deleting the package and its entry point; its tables remain empty in the schema.
- The core gains a generic reminder notification and a panel hook usable by `hub/` or any later module.
- A module's rows can outlive their case by one loop interval (five minutes) after retention deletes it.
- Country-specific forms (the ACN portal's) are not reproduced: drafts carry the directive's fields, and people enter them in the authority's own form.
