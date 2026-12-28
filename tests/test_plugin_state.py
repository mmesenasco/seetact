"""Plugin state (ADR 0014 amendment): a small JSON cursor per source that survives
restarts, opaque to the core, never personal data."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.plugins.api import MAX_STATE_BYTES

from .ingest_support import call, runtime_of


def _ctx(c: TestClient, name: str = "echo") -> Any:
    host = runtime_of(c).plugin_host
    assert host is not None
    return host.context(name)


def test_state_starts_empty_and_survives_a_restart(
    ingest_settings: Callable[..., Settings],
) -> None:
    settings = ingest_settings()
    with TestClient(create_app(settings)) as c:
        ctx = _ctx(c)
        assert call(c, ctx.load_state) == {}
        call(c, lambda: ctx.save_state({"cursor": "2026-03-01T12:00:00Z", "seen": 3}))
        assert call(c, ctx.load_state) == {"cursor": "2026-03-01T12:00:00Z", "seen": 3}
    with TestClient(create_app(settings)) as c:  # a new process, same database
        assert call(c, _ctx(c).load_state) == {"cursor": "2026-03-01T12:00:00Z", "seen": 3}


def test_each_source_has_its_own_state(ingest_settings: Callable[..., Settings]) -> None:
    with TestClient(create_app(ingest_settings())) as c:
        call(c, lambda: _ctx(c, "echo").save_state({"a": 1}))
        assert call(c, _ctx(c, "crowdsec").load_state) == {}


@pytest.mark.parametrize(
    ("state", "reason"),
    [
        ({"blob": "x" * (MAX_STATE_BYTES + 1)}, "too large"),
        ({"last_actor": "198.51.100.7"}, "address"),
        ({"last_actor": "2001:db8::7"}, "address"),
        ({"bad": object()}, "JSON"),
    ],
)
def test_state_that_is_too_large_or_holds_an_address_is_refused(
    ingest_settings: Callable[..., Settings], state: dict[str, Any], reason: str
) -> None:
    with TestClient(create_app(ingest_settings())) as c:
        ctx = _ctx(c)
        with pytest.raises(ValueError, match=reason):
            call(c, lambda: ctx.save_state(state))
        assert call(c, ctx.load_state) == {}
