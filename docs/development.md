# Development guide

## What this project is
seetact (codename Teufelsberg) is a self-hosted security operations layer for SOHO/SMEs, the MSPs serving them, and homelab users. It ingests signals from existing security tools, computes an explainable alert level (1–5), and later escalates to an AI-assisted virtual SOC. See `README.md`.

## Source of truth
- **Decisions:** `docs/adr/`. Read the index before proposing anything structural. Do not contradict an accepted ADR; if a change of direction is needed, propose a new ADR that supersedes it.
- **Product vision:** `docs/vision.md`.
- If code and ADRs disagree, open an issue.

## Working method
1. **Plan before code.** For any non-trivial task, write a short plan (files, interfaces, tests) in the issue and agree on it.
2. **Tests first.** Write or update tests before implementation. No feature is done without tests.
3. **Small PRs.** One issue → one branch → one PR. Branch names: `feat/…`, `fix/…`, `docs/…`, `chore/…`.
4. **Ask before adding a dependency.** State its license; only MIT/BSD/Apache-2.0 without discussion (ADR 0010). Never add GPL/AGPL code. A GPL/LGPL program may ship in the image only under ADR 0036 (separate process, Debian package, listed in the ADR and in `THIRD-PARTY-NOTICES.md`); never AGPL.
5. **Keep docs in step.** Update docs, sample config and this guide in the same PR as the change.
6. **Changes reach `main` and `release/*` only through reviewed pull requests.** While a release candidate is tested, fixes for it go to `release/X.Y` ("Cutting a release" in `changes/README.md`); new work goes to `main`.
7. **Record who decides.** Every new ADR carries `- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)` and `- Technical drafting: AI-assisted, reviewed and approved by the decision-makers` after its date. Every PR description has a **Product owner requirements** section: what the change must achieve and what was decided, or a link to the issue it implements.
8. **Check locally first (ADR 0029).** Run `ruff format --check`, `ruff check`, `mypy` and `pytest` before you push, and keep the branch up to date with `main` before it is merged.
9. **Changelog entries are fragments.** Add `changes/<PR number or branch>-<slug>.md` (see `changes/README.md`); never edit `CHANGELOG.md` directly outside a release.
10. **`deploy/` stays compatible with the last release.** Until the next tag, a PR that changes `deploy/` must still start with the last published image, because GitOps stacks follow `main`: keep old variable names and pass no value that image cannot read. See "Cutting a release" in `changes/README.md`.

## Conventions
- The product is called **seetact** in everything a user reads (UI, notifications, CLI help and messages, setup guides, user docs). "Teufelsberg" is the codename: it stays only in technical identifiers (Python package, paths, metric names, wire and file formats). Environment variables use `SEETACT_`; `TEUFELSBERG_` is read until 1.0 (ADR 0042).
- Python, fully typed; English for code, comments, docs and commit messages.
- Licence (ADR 0024, 0074): AGPL-3.0-only, with a commercial licence from the copyright holder. Every Python file under `src/` and `scripts/` starts with the two SPDX lines (`tests/test_licence_headers.py`). Outside contributions are merged only once the CLA check (`CLA.md`) is green.
- Formatting and linting: `ruff`; types: `mypy` (strict on `src/`); tests: `pytest`, run in CI against both SQLite and PostgreSQL. Tests get an already-migrated database; mark a test `fresh_db` when it needs an empty, unmigrated one.
- Background loops wait with `_pause()` (core) or `ctx.pause()` (plugins and feeds) and stop between iterations; never cancel work mid-transaction on shutdown.
- All timestamps UTC; the time base of the level and correlation engines is `received_at` (`observed_at` is display only).
- Correlation rules use the restricted Sigma correlation subset of ADR 0019: normalized fields only, no regex modifiers, bounded state that signals saturation instead of dropping.
- IP addresses and usernames are personal data (GDPR): respect configured retention. Evidence tables (audit, level and confidence changes) are immutable and hash-chained, and hold personal data only as vault tokens (ADR 0012) — never write clear values there, never add an update path.
- Usernames from plugins go to `EventIn.personal` (one-way pseudonyms, for attempted names) or `EventIn.identity` (vault tokens the `identity` scope can resolve, for accounts the response acts on; ADR 0034). Never put them in `attributes`.
- Devices a source names outside a security event (DHCP leases, ARP) go to `ObservationIn` (ADR 0035): they update the asset table only, never events or the level. Asset zone, precision and criticality are computed when read; do not store them.
- Config: YAML + env vars; secrets only from env or secret files.
- Every persisted record carries a `site_id` (ADR 0004).
- Plugins talk to the core only through `PluginContext` (ADR 0014): no imports of the database layer, the vault or other plugins. Feeds that need core data (KEV) are core components under `feeds/` (ADR 0021), still managed as sources. Plugin text (error messages, logs, `PayloadError` messages) is third-party input: only snake_case error codes enter evidence; messages are IP-redacted and truncated.
- Local helper models (ADR 0064) live in `teufelsberg.embed`: non-generative, pinned by revision and SHA-256, downloaded only when a person turns them on, output chosen from what seetact holds, nothing in the level or confidence depends on them. `onnxruntime` and `numpy` are imported only inside `embed/model.py`; tests use a fake embedder.
- Events about seetact itself (category `self`, types `seetact.*`; ADR 0065) are made only by `teufelsberg.self_signals` from the audit chain, on an internal source per site (`origin="core"`): queries that list or manage sources filter with `Source.managed()`, and the engine leaves the category out of the level. A new security-relevant audit action gets its mapping there.
- The sentinel (`teufelsberg.sentinel`, ADR 0065) runs apart from seetact with its own configuration: its code never imports `teufelsberg.db`, the vault, the evidence writer or SQLAlchemy (`tests/test_sentinel.py` checks it). What crosses is the heartbeat of `sentinel/protocol.py`, never personal data.
- Every correlation rule ships with its response guide in `src/teufelsberg/guides/` (ADR 0043): generic steps, roles not people, no compliance wording; `tests/test_guides.py` checks it.
- A collector that feeds a correlation rule has a test that parses its own fixtures and makes that rule fire through the shipped library (`tests/collector_rules.py`; `tests/test_collectors_feed_rules.py`, `tests/test_fortigate_correlation.py`). Hand-written rule examples alone do not prove a plugin sets the fields a rule reads.
- Every plugin option the wizard shows has `title=N_(...)` (a label, no full stop) and `description=N_(...)` (one sentence); `teufelsberg.i18n.N_` marks them, the page translates them. Options with a default fold under "Advanced options" unless marked `json_schema_extra=MAIN`; an offline copy of a catalogue is an `OfflineFileRef`, never a credential.
- Teufelsberg is not a SIEM (ADR 0013): do not add general log storage or search; propose an export instead.
- Detection stays in external engines; Teufelsberg correlates their findings and never inspects or filters traffic itself (ADR 0025). Passive discovery is an inventory function only (ADR 0027).
- Third-party data is never redistributed: only open, redistributable sources are preloaded, everything else is BYO-key (ADR 0023).
- Every API endpoint declares the token scope it needs (ADR 0015).
- Every page and endpoint that touches a site's data checks the person's sites with `teufelsberg.auth.sites` (`site_id_for`, `ensure_site`, `visible_sites`): another site's records answer 404 (ADR 0062). `require_scope("admin")` is for an admin of all sites; a route about one site's settings uses `require_scope("admin", any_site=True)` and checks that site. `tests/test_site_access.py` walks every route as people of one site.
- `compliance/` and `hub/` are separable first-party modules (ADR 0016, 0073): the core never imports them (`tests/test_compliance.py` checks it); they register in the entry-point group `teufelsberg.modules` and reach core pages only through `teufelsberg.modules` (routers, case and site panels, a periodic task). Their tables are on the core's `Base` in the one migration chain; rows about a case carry `case_id` without a foreign key and the module's loop removes orphans.
- Describe workflows, never compliance outcomes: no "NIS2 compliant" or "makes you compliant" in code, docs or UI (ADR 0016).
- UI structure, URLs and principles follow `docs/design/ui-ia.md`: API endpoint first (`/api/v1/...`), then the page.
- Visual changes start in the product (`app.css`, `display.css`, the templates), never only in the public demo; the demo takes them from the product. Colours that mean something are tokens in `:root` (the AI's colour is `--ai`), not hex values in rules.
- All user-facing text is translation-ready: `{% trans %}`/`_()` in templates, `teufelsberg.i18n._` in Python; full sentences with placeholders, never concatenated fragments. English only for now.
- Logs: structured JSON to stdout; never log secrets or full raw payloads at INFO.

## Security rules (non-negotiable)
- **No write actions** on external systems (ADR 0002) except through an actuator (ADR 0007, 0072): a plugin role with its own write credential, off until a person enables it, running only approved actions, each time-bound, undone by seetact's own timer, under the kill switch and the caps (`teufelsberg.executions`). Actuators see the core only through their context (options, secrets, log). **AI calls** go only through `teufelsberg.ai`, only to connections a person configured, and nothing in the level or confidence may depend on them (ADR 0047). Provider answers are attacker-influenced input: validate them against a schema and never follow redirects with a key.
- Treat all ingested data as attacker-controlled: validate, size-limit, never `eval`, never pass raw strings to shells or templates unescaped.
- **Silence is not safety:** missing or stale data must never make the situation look calmer. Stale sources degrade the confidence state; they never read as "normal".
- Inbound webhooks require authentication (shared secret or HMAC), body size caps and rate limits; floods are aggregated, not silently dropped.
- The web UI and API require authentication (ADR 0011); no anonymous endpoints except `/healthz` and `/readyz`. State-changing UI requests are CSRF-protected.
- Hold the least privilege possible on integrated systems: prefer push from the source over holding its credentials.
- Never commit secrets, real IPs of any network, or real logs. Test fixtures use documentation IP ranges (RFC 5737 / RFC 3849).

## Commands
```bash
uv venv -p 3.13 .venv && uv pip install -p .venv/bin/python -e ".[dev]"   # install
.venv/bin/pytest -q -n auto                           # tests on SQLite, in parallel (pytest-xdist)
TB_TEST_DATABASE_URL=postgresql+asyncpg://user:pw@host/db .venv/bin/pytest -q -n auto   # tests on PostgreSQL (DB and db_gwN are wiped; needs CREATEDB)
.venv/bin/ruff format src tests scripts && .venv/bin/ruff check src tests scripts && .venv/bin/mypy   # format, lint, types
seetact serve | migrate | create-admin --login X | sentinel [--sentinel-config F] serve|status|maintenance 30m|clear [KEY]|test|release|share import [--file F] | watcher [--watcher-config F] serve|status|test | decoy token --name N --owner X|account --login X|source --name N --plugin P --site S --trap-url U|list | user list|create --login X --role viewer|analyst|admin [--site S] [--identity]|set --login X [--role R|none] [--site S] [--identity on|off] [--break-glass on|off]|erase --login X | access local-sign-in on | retention plan|run | vault rotate-key [--new-key-file F] [--shares-dir D]|adopt-key|split --out D [--recovery-to-screen] | backup create|verify|restore DIR [--force] | token create --name N --scopes read --user X [--site S]|list|revoke ID | display list|revoke NAME | geoip status|update | model status|install --from DIR | tls show [--pem] | source list|show|create|connect|status|senders|retire|restore | source credential set|clear SOURCE OPTION (value on stdin) | source-token create|check|rotate SOURCE | rules list|test|export|bench [DIR] | scenario list|run [NAME] | replay --site S|--file F [--engine-config F] [--rules D] | export --site S [--since T] [--until T] [--include-personal-data] [-o F] | actions status|stop|resume | actuator list|check NAME|credential set|clear NAME OPTION (value on stdin) | notify list|test NAME | ai list|test NAME | ai eval NAME [--model M] [--scenario S] [--role investigation|response|verify] | verify
python scripts/changelog.py [--dry-run]               # fold changes/ fragments into CHANGELOG.md (at release)
docker build -t teufelsberg:dev .                     # local image; CI publishes ghcr.io images for v* tags and :nightly each night (ADR 0018, 0059); see deploy/compose, deploy/swarm, deploy/k8s
```
New migration: `SEETACT_DATABASE__URL=sqlite+aiosqlite:////tmp/gen.db python -c "from teufelsberg.db.migrate import alembic_config; from alembic import command; command.upgrade(alembic_config(),'head'); command.revision(alembic_config(), message='...', autogenerate=True)"`, then review it and replace model-specific types with plain `sa.*` types.
