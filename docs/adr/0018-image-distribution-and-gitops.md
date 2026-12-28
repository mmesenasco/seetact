# ADR 0018 — Image distribution and pull-based GitOps

- Status: Accepted, amended by [ADR 0029](0029-continuous-integration.md) (branch images on demand) and [ADR 0059](0059-nightly-image.md) (one development image, `:nightly`, instead of `:main`) and [ADR 0074](0074-publication-and-contributions.md) (image published as `seetact` and `teufelsberg` until 1.0)
- Date: 2026-11-19
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Extends: ADR 0004

## Context
ADR 0004 names Docker Compose (including Swarm) and Kubernetes as targets, but images were only built in CI, never published. Hosts had to build from source, which is slow on ARM and means the deployed image is not the one CI tested. Users deploy from Git (e.g. Portainer Git stacks).

## Decision
- **CI publishes the image** to GHCR (`ghcr.io/<owner>/teufelsberg`) for every push to a branch or `v*` tag of this repository, after lint, tests and the license gate pass. The image is multi-arch (amd64, arm64) and carries OCI labels and an SBOM artifact. Builds from fork pull requests run but never push.
- **Tags:** the branch name (`main`, `feat-…`), the commit (`sha-<7>`), and from the first release, the semantic version (`0.1.0`, `0.1`). There is no `latest` before the first release.
- **Visibility follows the repository:** the images are public, like the source (ADR 0074).
- **Swarm stack** (`deploy/swarm/stack.yml`) joins Compose and Kubernetes as a supported target. It runs one replica pinned to a labelled node (local volume), uses external secrets and configs, updates stop-first, and publishes one port on that node only (`mode: host`, so client addresses are preserved and existing CrowdSec and proxy stacks need no change).
- **GitOps is pull-based:** the deployment tool polls Git and the registry. CI never calls into the user's infrastructure (no inbound webhooks), so no management interface needs to be exposed to the internet.
- **Deployed hosts never build.** For reproducible deployments, pin `sha-…` (or a version) rather than a branch tag.

## Consequences
- Every deployment runs exactly what CI tested, with its SBOM.
- Moving tags need the deployment tool to re-pull images; this is documented in `docs/deploy/swarm-gitops.md`.
- Branch images accumulate in GHCR. Automated cleanup of images for deleted branches is added when the volume grows. Any cleanup must handle multi-arch manifests, because deleting "untagged" platform manifests breaks tagged images.
- Image signing (e.g. cosign) is deferred to the first release.
