# ADR 0074 — Publication of the repository and external contributions

- Status: Accepted
- Date: 2026-12-21
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Implements: [ADR 0024](0024-licence-agpl-and-dual-licensing.md) ("effective on publication")
- Amends: [ADR 0010](0010-licensing-and-dependencies.md) (repository private), [ADR 0018](0018-image-distribution-and-gitops.md) and [ADR 0059](0059-nightly-image.md) (image name)

## Context
ADR 0024 chose the AGPL-3.0 for the Community Edition with a separate commercial licence, and left the licence file, the SPDX headers and the CLA to the day of publication. The repository is now published: seetact is shown publicly as a working product, and outside people can read the code, report problems and, if they want, contribute.

Two practical questions came with it: what the public repository and image are called, and how a contributor signs the CLA.

## Decision
- **Licence in force.** `LICENSE` holds the AGPL-3.0 text. The licence is **AGPL-3.0-only**, not "or later", so the copyright holder decides whether a future version of the licence applies. `pyproject.toml` declares it, and every Python file under `src/` and `scripts/` starts with `SPDX-FileCopyrightText` and `SPDX-License-Identifier` lines (`tests/test_licence_headers.py`). A commercial licence remains available from the copyright holder (ADR 0024).
- **Name.** The GitHub repository is `mmesenasco/seetact`; The Python package, paths and other technical identifiers keep the codename (ADR 0042, ADR 0051).
- **Images under two names until 1.0.** CI publishes every image as `ghcr.io/mmesenasco/seetact` and as `ghcr.io/mmesenasco/teufelsberg`, with the same tags. The public name is `seetact`; the old one keeps running stacks updating. `deploy/` moves to the new name with the first tag after this ADR (rule of `changes/README.md`), and the old name stops at 1.0.
- **Contributions under a CLA from the first one.** `CLA.md` (version 1.0) is an individual CLA modelled on the Apache ICLA, with an explicit right to distribute contributions under other licence terms, which dual licensing needs. Contributors keep their copyright. CLA Assistant (cla-assistant.io) checks every pull request and lets the contributor sign once with their GitHub account; the text is the same as `CLA.md`.
- **CLA versions.** A change to the CLA becomes a new version for new signatures; signatures to an earlier version keep covering the contributions made under it.
- **Security reports in private.** `SECURITY.md` sends reports to GitHub private vulnerability reporting, with response goals and 90 days before disclosure.
- **No real network data in the repository.** No real address, host name or log of any network is committed; tests and examples use documentation ranges (RFC 5737, RFC 3849).
- **Outside contributions run CI after approval.** Workflows of outside contributors run on GitHub-hosted runners (ADR 0029) only once the maintainer approves them, and never get registry write access.

## Consequences
- Anyone can run, audit and modify seetact under the AGPL; a hosted modified copy must publish its changes, or buy a licence.
- A first-time contributor's pull request waits until the CLA check is green.
- The docs say which of the two image names to use; the old one has an end date.
