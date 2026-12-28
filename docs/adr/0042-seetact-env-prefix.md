# ADR 0042 — Environment variables take the product's name: `SEETACT_`, with `TEUFELSBERG_` still read until 1.0

- Status: Accepted
- Date: 2026-11-28
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Relates to: [ADR 0004](0004-deployment-targets.md), [ADR 0018](0018-image-distribution-and-gitops.md)

## Context
The product is called seetact; "Teufelsberg" is the codename and stays only in technical identifiers. Of those, the environment variables are the one users write by hand: every compose file, Swarm stack and Kubernetes manifest sets `TEUFELSBERG_DATABASE__URL`, `TEUFELSBERG_SECRETS__VAULT_KEY_FILE` and the like. A product called seetact configured through `TEUFELSBERG_*` is confusing for a new user and looks like a leftover.

Installations already run with the old names, some with secrets mounted through `*_FILE` variables. Renaming them at once would stop those installations at the next image update, often unattended (ADR 0018 publishes images that a GitOps loop pulls). A missing vault key or database URL makes the service fail to start, and a missing optional setting silently falls back to its default. The second case is the dangerous one.

## Decision
1. **New prefix.** Configuration variables use `SEETACT_`, with the same rules as today: `__` for nesting, `_FILE` to read the value from a file, `SEETACT_CONFIG` for the YAML path, `SEETACT_ADMIN_LOGIN` and `SEETACT_ADMIN_PASSWORD_FILE` for the first admin.
2. **The old prefix is still read.** Every `TEUFELSBERG_` variable keeps working, with the same meaning, through all 0.x releases. Old and new names can be mixed, one variable at a time, so a deployment can move gradually.
3. **A conflict stops the start.** If both prefixes set the same setting (`SEETACT_X` and `TEUFELSBERG_X`, or one of them through `_FILE`) with different values, seetact refuses to start and names the setting, never the values. Equal values are accepted. Picking one silently could start the service against the wrong database or key.
4. **Old names are reported.** At startup seetact logs one warning listing the old variable names in use (names only, never values), and the settings pages show administrators a notice with the same list and the new names. The notice disappears once no old name is set. `seetact config env` prints the new name for each old variable in use, so the user can copy the lines.
5. **Removal is announced.** The old prefix is removed in 1.0. The changelog of every release from now until then repeats the notice. A 1.0 instance that finds `TEUFELSBERG_` variables refuses to start and names them, so a forgotten setting can never turn into a silent default.
6. **Everything we ship moves now.** Sample config, compose files, the Swarm stack, Kubernetes manifests, the Dockerfile and the docs use `SEETACT_` in the same PR that adds the new prefix.
7. **Out of scope.** The Python package name, the data directory `/var/lib/teufelsberg`, metric names, the `X-Teufelsberg-*` webhook headers, the CEF vendor field, backup and export format tags and the image name do not change here. Each one is a contract with another system or with existing data and would need its own decision. `TB_TEST_DATABASE_URL` is a developer setting and is not affected.

## Consequences
- New users only see seetact names; existing installations keep running after the update and are told what to change.
- The configuration loader reads two prefixes until 1.0, with conflict and warning tests for each rule above.
- Silence is not safety holds: a half-migrated deployment either works with the values it had or stops with a clear message, and never falls back to a default without saying so.
- Docs that users copy from (README, deploy guides) carry one short note on the old names until 1.0.
