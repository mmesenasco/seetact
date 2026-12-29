"""Shared helpers for ingestion tests: a test collector, event builder, app-loop calls."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any, ClassVar

from sqlalchemy import text
from starlette.testclient import TestClient

from teufelsberg.config import Settings
from teufelsberg.plugins.api import NO_OPTIONS, CollectorPlugin, EventIn, PayloadError
from teufelsberg.plugins.registry import register
from teufelsberg.runtime import Runtime

from .helpers import run_sql

SECRET = "ingest-secret-for-tests"  # test-only
T0 = datetime(2026, 11, 18, 21, 0, 0, tzinfo=UTC)


class EchoCollector(CollectorPlugin):
    """Test plugin: the body is {"events": [EventIn-like dicts], ...ignored keys}."""

    name: ClassVar[str] = "echo"
    mode: ClassVar[str] = "push"
    normalized_attributes: ClassVar[frozenset[str] | None] = None  # carries anything

    def default_freshness_s(self, options: dict[str, Any]) -> int:
        return 60

    def parse_push(self, body: bytes, options: Mapping[str, Any] = NO_OPTIONS) -> list[EventIn]:
        try:
            data = json.loads(body)
            return [EventIn.model_validate(e) for e in data["events"]]
        except (ValueError, KeyError, TypeError) as exc:
            raise PayloadError(str(exc)) from exc


register("echo", EchoCollector)


def ev(
    actor: str = "203.0.113.9", type_: str = "probe", observed: datetime = T0, **kw: Any
) -> dict[str, Any]:
    return {
        "category": kw.pop("category", "network"),
        "type": type_,
        "observed_at": observed.isoformat(),
        "actor": actor,
        "target": "web",
        "severity": 30,
        **kw,
    }


def push(client: TestClient, source: str, body: Any, secret: str = SECRET) -> Any:
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    return client.post(
        f"/ingest/{source}",
        content=data,
        headers={"Authorization": f"Bearer {secret}", "Content-Type": "application/json"},
    )


def events_in_db(settings: Settings) -> list[Any]:
    return run_sql(
        settings,
        text(
            "SELECT actor, type, count, aggregated, actor_internal, raw_ref, config_version "
            "FROM event"
        ),
    )


def runtime_of(client: TestClient) -> Runtime:
    rt: Runtime = client.app.state.runtime  # type: ignore[attr-defined]
    return rt


def call(client: TestClient, fn: Callable[[], Any]) -> Any:
    """Run a coroutine function on the app's event loop (DB connections are loop-bound)."""
    return client.portal.call(fn)  # type: ignore[union-attr]


def _process(
    client: TestClient,
    events: list[dict[str, Any]],
    at: datetime,
    source: str = "echo",
    raw: bytes | None = None,
) -> Any:
    rt = runtime_of(client)

    async def go() -> Any:
        return await rt.ingest.process(
            source, [EventIn.model_validate(e) for e in events], raw=raw, received_at=at
        )

    return call(client, go)


def quiet(client: TestClient, *loops: str) -> TestClient:
    """Stop some of the server's own background loops: the test runs their work itself,
    and nothing does it in between (on a busy CI runner the loop's poll comes in the
    middle of a test)."""
    for task in runtime_of(client).background:
        if task.get_name() in loops:
            task.cancel()
    return client


def quiet_sentinel(client: TestClient) -> TestClient:
    """The server's own heartbeat loop stopped: each test sends itself, and nothing
    else takes a question or advances the counter in between."""
    return quiet(client, "sentinel")


AI_LOOPS = ("engine", "ai-triage", "ai-investigation", "case-coordinator")


class QuietAiClient(TestClient):
    """A client whose server runs no engine or AI loop of its own: the AI tests step the
    engine and drain the triager, investigator, responder, verifier and coordinator
    themselves. A rise the server's own step took first would be queued too late."""

    def __enter__(self) -> QuietAiClient:
        super().__enter__()
        quiet(self, *AI_LOOPS)
        return self
