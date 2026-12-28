# ADR 0003 — Technology stack

- Status: Accepted
- Date: 2026-11-18
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

## Context
The tool should run well on small hardware (Raspberry Pi, mini PCs) — a design goal, not a hard constraint: features that genuinely need more resources are acceptable if they are optional. It must be simple to maintain and to audit, and avoid a frontend build pipeline.

## Decision
- **Language:** Python (current stable 3.x), fully type-annotated; English for code, comments and docs.
- **Web/API:** FastAPI. Every UI capability is also available through the HTTP API.
- **UI:** server-rendered templates with HTMX; no SPA, no JS build step.
- **Persistence:** SQLAlchemy with SQLite as default; PostgreSQL supported for multi-replica or larger deployments. Schema migrations with Alembic.
- **Configuration:** YAML file plus environment variables; secrets only via env or mounted secret files, never in the YAML committed to a repo.
- **Quality:** tests first (pytest), linting and formatting (ruff), type checking (mypy or pyright), all enforced in CI.

## Consequences
- One language end to end; contributions and AI-assisted work stay simple.
- HTMX limits rich client interactivity, accepted for an operations console.
- Supporting two databases requires keeping SQL portable (no SQLite- or Postgres-only features in core paths).
