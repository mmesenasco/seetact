"""Text from plugins (errors, logs) is third-party input: redacted, truncated, never chained."""

from __future__ import annotations

import json
import logging
from typing import Any

import pytest
from sqlalchemy import text
from starlette.testclient import TestClient

from teufelsberg.plugins.host import MAX_PLUGIN_TEXT

from .helpers import run_sql
from .ingest_support import call, runtime_of

HOSTILE = "cannot reach 198.51.100.23 (user root@2001:db8::5) " + "x" * 5000


def _status_changes(client: TestClient) -> list[dict[str, Any]]:
    rows = run_sql(
        runtime_of(client).settings,
        text("SELECT details FROM audit_entry WHERE action = 'source.status_changed'"),
    )
    return [d if isinstance(d, dict) else json.loads(d) for (d,) in rows]


def test_report_error_text_stays_out_of_the_chain(ingest_client: TestClient) -> None:
    ctx = runtime_of(ingest_client).plugin_host.context("echo")
    call(ingest_client, lambda: ctx.report_error(HOSTILE, code="lapi_unreachable"))
    (change,) = [c for c in _status_changes(ingest_client) if c["to"] == "error"]
    assert change["reason"] == "lapi_unreachable"  # the code only
    assert "198.51.100.23" not in json.dumps(change)


def test_report_error_text_is_redacted_and_truncated_in_the_api(
    ingest_client: TestClient,
) -> None:
    rt = runtime_of(ingest_client)
    ctx = rt.plugin_host.context("echo")
    call(ingest_client, lambda: ctx.report_error(HOSTILE))
    (last_error,) = run_sql(
        rt.settings, text("SELECT last_error FROM source WHERE config_ref = 'echo'")
    )[0]
    assert "198.51.100.23" not in last_error
    assert "2001:db8::5" not in last_error
    assert "<ip>" in last_error
    assert len(last_error) <= MAX_PLUGIN_TEXT


@pytest.mark.parametrize("code", ["Bad Code", "x" * 60, ""])
def test_invalid_error_code_falls_back(ingest_client: TestClient, code: str) -> None:
    ctx = runtime_of(ingest_client).plugin_host.context("echo")
    call(ingest_client, lambda: ctx.report_error("boom", code=code))
    (change,) = [c for c in _status_changes(ingest_client) if c["to"] == "error"]
    assert change["reason"] == "plugin_error"


def test_plugin_log_is_redacted_and_truncated(
    ingest_client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    ctx = runtime_of(ingest_client).plugin_host.context("echo")
    with caplog.at_level(logging.INFO):
        ctx.log.warning("probe failed for 203.0.113.8", detail=HOSTILE, peer=("192.0.2.1", 80))
    rendered = caplog.text
    assert "probe failed for <ip>" in rendered  # captured at all, not vacuously clean
    for ip in ("203.0.113.8", "198.51.100.23", "2001:db8::5", "192.0.2.1"):
        assert ip not in rendered
    assert "x" * (MAX_PLUGIN_TEXT + 1) not in rendered
