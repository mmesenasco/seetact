# ADR 0004 — Deployment targets and runtime model

- Status: Accepted, amended by [ADR 0028](0028-business-grade-outputs.md) (no Home Assistant add-on), extended by [ADR 0018](0018-image-distribution-and-gitops.md), amended by [ADR 0020](0020-runtime-managed-sources-and-credentials.md)
- Date: 2026-11-18
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

## Context
Users run Docker/Compose (incl. Swarm) or Kubernetes. Future channels include a Home Assistant add-on, native packages and appliance images, and a hub-and-sensors topology for MSPs.

## Decision
- **Supported targets now:** Docker Compose (single container) and Kubernetes (plain manifests in v0.1, Helm chart at release).
- **Later:** Home Assistant add-on; native package/systemd and appliance image; remote sensors reporting to a central hub.
- **Runtime model (12-factor):** the core is a Python package independent of Docker; config via env + mountable YAML (ConfigMap); secrets separated; logs as JSON to stdout; `/healthz` and `/readyz` endpoints; images built for amd64 and arm64.
- **Single active instance** in v0.1: the level engine is stateful and must not run twice. Horizontal scaling is out of scope until needed (and would require PostgreSQL).
- **Sites from day one:** every event, signal, level, incident and action belongs to a `site`. v0.1 runs with one implicit site.

## Consequences
- New packaging targets are wrappers around the same core, not forks.
- The `site` dimension costs little now and avoids a rewrite for multi-site/MSP editions.
- SQLite on Kubernetes requires a single replica with a persistent volume.
