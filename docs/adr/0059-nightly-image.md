# ADR 0059 — One development image, built each night

- Status: Accepted, amended by [ADR 0074](0074-publication-and-contributions.md) (image name)
- Date: 2026-12-09
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: [ADR 0018](0018-image-distribution-and-gitops.md) (which images are published), [ADR 0029](0029-continuous-integration.md) (what a merge to `main` and the nightly run do)

## Context
Every merge to `main` built and published a multi-arch `:main` image, with the arm64 half emulated. On a day with many merges, pull requests waited behind image builds that no deployment used: a test deployment updates once a day at most. A single image built each night gives faster pull requests and a test deployment that updates itself each morning.

## Decision
1. **One development image, `:nightly`.** The scheduled run (02:17 UTC) runs only when `main` changed in the last 25 hours. It runs the checks and the full test matrix (Python 3.13, 3.14 and 3.15, on SQLite and PostgreSQL), then publishes `:nightly` and `:sha-…` for amd64 and arm64.
2. **A merge to `main` publishes no image.** It still tests Python 3.13, or reuses the branch's result for the same tree (ADR 0029, decision 4). `:main` is no longer published; the last one stays in the registry until it is cleaned up.
3. **On demand:** a manual run on `main` publishes `:nightly` at once, and a manual run on a branch publishes that branch's image, as before.
4. **Releases are unchanged:** `v*` tags publish `:X.Y.Z`, `:X.Y` and `:sha-…`, multi-arch. `latest` keeps its meaning of the last release and is not the development image.
5. **Deployments:** the Swarm stack defaults to `TB_IMAGE_TAG=nightly` and follows `refs/heads/main`, with image re-pull on polling. The stack file on `main` stays compatible with the last release (docs/development.md, rule 10), and therefore also with the last night's image, which is newer.

## Consequences
- Merges free the runners within minutes, and the image is built once a day instead of once per merge.
- A failure that shows only in the image build, or only on Python 3.14 or 3.15, is found by the next night, before the image is published: a failing night publishes nothing and the previous `:nightly` stays.
- A change is on the test deployment the morning after its merge, or right away with a manual run.
- When this change lands, no `:nightly` exists until the first night or a manual run on `main`.
