"""Rejected ingest requests: bounded evidence, no attacker text or clear IPs in the chain."""

from __future__ import annotations

import json
from typing import Any

import pytest
from sqlalchemy import text
from starlette.testclient import TestClient

from teufelsberg.ingest.routes import GLOBAL_AUDITS_PER_MIN, RejectionThrottle
from teufelsberg.plugins.api import PayloadError, redact_ips

from .helpers import run_sql
from .ingest_support import SECRET, T0, _process, ev, events_in_db, push, runtime_of


def _rejections(client: TestClient) -> list[tuple[str, str, dict[str, Any]]]:
    rows = run_sql(
        runtime_of(client).settings,
        text(
            "SELECT chain_id, subject, details FROM audit_entry "
            "WHERE action = 'ingest.rejected' ORDER BY seq"
        ),
    )
    return [(c, s, d if isinstance(d, dict) else json.loads(d)) for c, s, d in rows]


def test_rotating_unknown_source_names_write_one_entry(ingest_client: TestClient) -> None:
    for i in range(50):
        assert push(ingest_client, f"made-up-{i}", {"events": []}).status_code == 401
    rejections = _rejections(ingest_client)
    assert len(rejections) == 1  # one throttle key for every unknown name
    _, subject, details = rejections[0]
    assert subject == "source:unknown"
    assert "made-up" not in json.dumps(details)  # attacker-chosen text stays out of evidence
    throttle = runtime_of(ingest_client).ingest_throttle
    assert len(throttle._last) == 1  # memory bounded too


def test_global_ceiling_on_rejection_entries() -> None:
    throttle = RejectionThrottle()
    keys = [(f"src-{i}", "reason") for i in range(GLOBAL_AUDITS_PER_MIN + 10)]
    allowed = [k for k in keys if throttle.should_audit(k)[0]]
    assert len(allowed) == GLOBAL_AUDITS_PER_MIN
    # what was held back is reported with the next entry, never silently lost
    assert throttle.suppressed_total() == 10


def test_parser_error_text_never_reaches_the_chain(ingest_client: TestClient) -> None:
    # The echo plugin raises PayloadError(str(pydantic error)), which quotes the input value.
    bad = {"events": [ev(actor="203.0.113.77", severity="not-a-number")]}
    assert push(ingest_client, "echo", bad).status_code == 422
    ((_, _, details),) = _rejections(ingest_client)
    assert details["reason"] == "invalid_payload"
    assert details["error_code"] == "invalid_payload"
    assert "203.0.113.77" not in json.dumps(details)
    assert "error" not in details


def test_plugin_error_code_is_recorded(ingest_client: TestClient) -> None:
    rt = runtime_of(ingest_client)
    plugin = rt.sources["echo"].plugin

    def boom(body: bytes, options: object = None) -> list[Any]:
        raise PayloadError("value 198.51.100.4 is odd", code="bad_actor_field")

    plugin.parse_push = boom  # type: ignore[method-assign]
    assert push(ingest_client, "echo", {"events": []}).status_code == 422
    ((_, _, details),) = _rejections(ingest_client)
    assert details["error_code"] == "bad_actor_field"
    assert "198.51.100.4" not in json.dumps(details)


@pytest.mark.parametrize("code", ["has space", "x" * 100, "UPPER", ""])
def test_invalid_error_codes_fall_back(code: str) -> None:
    assert PayloadError("m", code=code).code == "invalid_payload"


def test_redact_ips() -> None:
    assert redact_ips("from 203.0.113.5 and 2001:db8::7 at 21:00:05") == (
        "from <ip> and <ip> at 21:00:05"
    )
    # with a port glued on, and look-alikes that are not addresses
    assert redact_ips("to 198.51.100.4:22, [2001:db8::1]:443") == "to <ip>:22, [<ip>]:443"
    assert redact_ips("version 1.2.3.4.5 and 999.1.1.1:80") == "version 1.2.3.4.5 and 999.1.1.1:80"


def test_raw_file_is_removed_when_the_transaction_fails(
    ingest_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt = runtime_of(ingest_client)
    raw_root = rt.settings.data_dir / "raw"

    async def fail(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("database unavailable")

    monkeypatch.setattr(rt.ingest, "_dedup_or_insert", fail)
    with pytest.raises(RuntimeError):
        _process(ingest_client, [ev()], T0, raw=b'{"events": []}')
    assert not [p for p in raw_root.rglob("*.json")]  # no orphan with personal data


def test_secret_is_still_required(ingest_client: TestClient) -> None:
    assert push(ingest_client, "echo", {"events": []}, secret=SECRET + "x").status_code == 401


def test_dedup_never_merges_events_that_differ_in_meaning(ingest_client: TestClient) -> None:
    """A success must not disappear into a run of failures of the same type."""
    rt = runtime_of(ingest_client)
    failure = ev(category="authentication", type_="login", attributes={"outcome": "failure"})
    success = ev(category="authentication", type_="login", attributes={"outcome": "success"})
    assert push(ingest_client, "echo", {"events": [failure, failure, success]}).status_code == 202
    rows = events_in_db(rt.settings)
    assert len(rows) == 2  # the two failures merged, the success kept apart
