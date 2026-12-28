# ADR 0029 — Continuous integration

- Status: Accepted
- Date: 2026-11-24, revised 2026-12-28
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amended by: [ADR 0059](0059-nightly-image.md) (no image on merges to `main`; `:nightly` instead)
- Amends: [ADR 0018](0018-image-distribution-and-gitops.md) (when images are published)

## Context
seetact is a security product, so every change must show that it works, that it is typed and formatted, that its dependencies have an allowed licence and that it behaves the same on both databases. What reaches users must be exactly what was tested, and contributors must get a clear answer quickly.

## Decision
1. **Every change is checked before it is merged:** format, lint, strict types, the licence gate (ADR 0010) and the whole test suite, on SQLite and on PostgreSQL.
2. **What ships is tested on every supported Python version.** `v*` tags, the nightly run and manual runs test Python 3.13, 3.14 and 3.15 before an image is built. Pull requests from forks run the same matrix.
3. **Images are built only from a green run** and published as [ADR 0059](0059-nightly-image.md) decides, for amd64 and arm64, each with its SBOM. A tag that does not match the package version publishes nothing.
4. **Tests run on arm64**, the architecture of small reference hardware; images are built for both architectures.
5. **The tested tree is the merged tree.** A merge that brings exactly the tree a branch run has tested reuses that result; any other merge is tested again.
6. **Documentation-only changes** do not start the pipeline.
7. **Runs do not get in each other's way.** A new push replaces the run of the same branch; runs on `main` and the nightly run always finish. Every job has a timeout.
8. **Outside contributions** run after the maintainer approves them (ADR 0074) and never get registry write access.
9. **The suite stays fast:** tests run in parallel with `pytest-xdist`, the migrated schema is reused, and every run prints the 25 slowest tests.
10. **Changelog entries are fragments.** Each pull request adds a file under `changes/`; `scripts/changelog.py` folds them in when a release is prepared, so open pull requests never conflict.

## Consequences
- A published image has always passed every check, on every supported version.
- A failure that shows only on a newer Python version is found by the nightly run, before `:nightly` is published.
- Contributors run the same commands locally (`CONTRIBUTING.md`).
