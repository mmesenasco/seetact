# ADR 0017 — Technology stack: rationale, risks and revisit triggers

- Status: Accepted
- Date: 2026-11-19
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Extends: ADR 0003

## Context
ADR 0003 chose Python without recording why it fits this product, which risks come with it, or when the choice should be reopened. A later review confirmed the choice; this ADR records that reasoning so it is not re-litigated without new evidence.

## Decision
**Python stays.** The rationale:
- The workload is I/O-bound and low-volume (webhooks, polling, small inventory matching, state updates). Network and database dominate; the language is not the bottleneck at SOHO/SME or typical MSP scale.
- Python with FastAPI, SQLAlchemy and Alembic is a mature, productive and widely known stack for this kind of service, so outside contributors can read it.
- The AI-supported SOC (ADR 0009) lives in Python's ecosystem: model SDKs, local-model clients and data tooling are first-class there.
- Go was the serious alternative (single static binary, low memory, smaller dependency tree). It does not justify a switch once the core is built.

**The risks that matter are not raw performance.** Each has a required mitigation:
1. **Dependency supply chain.** A security product with a large PyPI tree is a target. Runtime dependencies are pinned with hashes in a lockfile, installs in CI and in the image verify the hashes, and a vulnerability audit (e.g. `pip-audit`) runs in CI next to the license check (ADR 0010). Every new runtime dependency must justify its weight.
2. **Attacker-controlled input.** Ingested payloads are hostile (see the security rules of `docs/development.md`). In addition: strict Pydantic models at every ingestion boundary, no `pickle`, no unsafe YAML loading of external data, and no backtracking-prone regular expressions over attacker-controlled fields (ReDoS); prefer bounded parsing or linear-time matching.
3. **Blocking calls on the event loop.** One synchronous library call (HTTP client, file or database I/O, an SDK without async support) silently stalls the whole orchestrator. Sync-only libraries run via `asyncio.to_thread`; the test suite runs with asyncio debug mode and a slow-callback threshold so blocking regressions fail tests.
4. **SQLite write concurrency.** SQLite has a single writer and async drivers use a thread. WAL mode and a busy timeout are already set; batched inserts are preferred on hot paths, and PostgreSQL is the documented answer for multi-replica or large deployments (ADR 0003, 0004).
5. **Typing as a gate, not a label.** `mypy --strict` on `src/` blocks CI (already the case); this must not be relaxed to land features.
6. **Plugin isolation.** Official plugins run in-process and are therefore *not* isolated from each other at runtime; only the `PluginContext` import boundary separates them. Real isolation exists only for out-of-process plugins (ADR 0014). Docs must not describe in-process plugins as sandboxed.

**Revisit triggers.** The language choice is reopened (as a new ADR) only on measured evidence, for example:
- sustained ingestion that one instance cannot keep up with after database tuning and batching (e.g. a hub deployment far beyond typical MSP size);
- event-loop lag above the level engine tick budget under realistic load;
- memory footprint preventing the reference small-hardware target from running the core;
- a component with hard latency requirements that the network path does not already dominate.

**Migration means extraction, not a rewrite.** If a trigger fires, the affected component is replaced behind an existing boundary:
- **Plugins:** the out-of-process `PluginContext` API (ADR 0014) is language-neutral HTTP/JSON, so a collector or actuator can be written in Go or Rust without touching the core.
- **Level engine:** a pure function over plain data (ADR 0005); it can be reimplemented as a native extension or a separate service and validated against the same test vectors.
- **Ingestion front:** a high-volume webhook/MQTT receiver can become a separate service that validates, aggregates and forwards to the core API.
- **`hub/` and `compliance/`:** separate modules with one-way dependencies (ADR 0016), replaceable on their own.
- **Data:** the database schema, migrations and HTTP API are the contracts; any replacement component speaks them.

## Consequences
- The stack decision is settled with explicit, measurable reopening conditions.
- New CI work: hash-pinned lockfile, vulnerability audit, asyncio slow-callback check in tests.
- Keeping boundaries clean (ADR 0005, 0014, 0016) is also what keeps a future partial migration cheap; violating them is a review blocker for that reason too.
