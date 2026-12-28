"""``GET /metrics`` (ADR 0028): Prometheus text format, read scope, silence visible."""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import update
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import Source
from teufelsberg.metrics import CONTENT_TYPE, label_value

from .conftest import csrf_header, login
from .ingest_support import call, push, runtime_of

# --- a strict parser for the text exposition format 0.0.4 -----------------------------------

NAME = r"[a-zA-Z_:][a-zA-Z0-9_:]*"
LABEL = r'[a-zA-Z_][a-zA-Z0-9_]*="(?:[^"\\\n]|\\\\|\\"|\\n)*"'
SAMPLE = re.compile(rf"^({NAME})(\{{(?:{LABEL})(?:,{LABEL})*\}})? (\S+)(?: (-?\d+))?$")
HELP = re.compile(rf"^# HELP ({NAME}) (.*)$")
TYPE = re.compile(rf"^# TYPE ({NAME}) (counter|gauge|histogram|summary|untyped)$")
LABEL_PAIR = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"')

Samples = dict[str, list[tuple[dict[str, str], float]]]


def _unescape(value: str) -> str:
    return re.sub(r"\\(.)", lambda m: {"n": "\n"}.get(m.group(1), m.group(1)), value)


def parse(text: str) -> Samples:
    """Parse and validate; any deviation from the format fails the test."""
    assert text.endswith("\n")
    families: Samples = {}
    typed: set[str] = set()
    for line in text.rstrip("\n").split("\n"):
        if m := HELP.match(line):
            assert m.group(1) not in families, f"HELP repeated for {m.group(1)}"
            families[m.group(1)] = []
            continue
        if m := TYPE.match(line):
            assert m.group(1) in families
            assert m.group(1) not in typed
            typed.add(m.group(1))
            continue
        m = SAMPLE.match(line)
        assert m, f"not a valid sample line: {line!r}"
        name = m.group(1)
        assert name in typed, f"sample before its TYPE: {name}"
        labels = {k: _unescape(v) for k, v in LABEL_PAIR.findall(m.group(2) or "")}
        value = float(m.group(3))
        assert not math.isnan(value)
        families[name].append((labels, value))
    return families


def value(samples: Samples, name: str, **labels: str) -> float | None:
    for got, v in samples[name]:
        if all(got.get(k) == want for k, want in labels.items()):
            return v
    return None


# --- unit ----------------------------------------------------------------------------------


def test_label_values_are_escaped() -> None:
    hostile = 'a"b\\c\nd'
    escaped = label_value(hostile)
    assert escaped == 'a\\"b\\\\c\\nd'
    assert parse(f'# HELP x h\n# TYPE x gauge\nx{{l="{escaped}"}} 1\n')["x"][0][0]["l"] == hostile


def test_the_parser_rejects_malformed_lines() -> None:
    with pytest.raises(AssertionError):
        parse('# HELP x h\n# TYPE x gauge\nx{l="unterminated} 1\n')
    with pytest.raises(AssertionError):
        parse("x 1\n")


# --- endpoint ------------------------------------------------------------------------------


@pytest.fixture
def client(ingest_settings: Callable[..., Settings], tmp_path: Path) -> Iterator[TestClient]:
    key = tmp_path / "hmac.key"
    key.write_text("hmac-key-for-tests-0123456789", encoding="utf-8")
    hook = {
        "name": "soc",
        "kind": "webhook",
        "url": "https://hooks.example/tb",
        "secret_file": str(key),
    }
    settings = Settings.model_validate({**ingest_settings().model_dump(), "notifications": [hook]})
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:

        async def quiet() -> None:  # no real delivery attempts during the test
            for task in runtime_of(c).background:
                if task.get_name() == "notify":
                    task.cancel()

        call(c, quiet)
        yield c


def _scrape(c: TestClient) -> Samples:
    """Like Prometheus: a read-only bearer token, no session cookie."""
    login(c)
    c.headers.update(csrf_header(c))
    token = c.post("/api/v1/tokens", json={"name": "prom", "scopes": ["read"]}).json()["token"]
    c.cookies.clear()
    r = c.get("/metrics", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert r.headers["content-type"] == CONTENT_TYPE
    return parse(r.text)


def test_metrics_need_a_token_and_never_redirect(client: TestClient) -> None:
    r = client.get("/metrics", follow_redirects=False)
    assert r.status_code == 401
    assert r.headers["www-authenticate"] == "Bearer"


def test_before_the_engine_runs_confidence_is_unknown(
    ingest_settings: Callable[..., Settings],
) -> None:
    # with the engine off no site state is ever written: nothing to race with
    doc = ingest_settings().model_dump()
    doc["engine"]["enabled"] = False
    with TestClient(create_app(Settings.model_validate(doc)), client=("198.51.100.5", 1)) as c:
        m = _scrape(c)
    assert m["teufelsberg_alert_level"] == []  # no number rather than a reassuring 1
    assert value(m, "teufelsberg_confidence", site="default", state="unknown") == 1
    assert value(m, "teufelsberg_confidence", site="default", state="ok") == 0


def test_level_confidence_sources_and_notifications(client: TestClient) -> None:
    service = runtime_of(client).engine_service
    assert service is not None

    async def fresh() -> None:
        async with runtime_of(client).sessionmaker.begin() as s:
            await s.execute(update(Source).where(Source.config_ref != "canary").values(status="ok"))
            await s.execute(
                update(Source).where(Source.config_ref == "canary").values(status="stale")
            )

    call(client, fresh)
    now = datetime.now(UTC)
    call(client, lambda: service.step(now))
    body = {
        "local_time_adjusted": "2026-11-20 10:00:00.000000",
        "logtype": 4002,
        "src_host": "203.0.113.7",
        "dst_host": "192.0.2.10",
        "dst_port": 22,
        "node_id": "nas-backup",
        "logdata": {"USERNAME": "root", "PASSWORD": "x"},
    }
    assert push(client, "canary", body).status_code == 202
    call(client, lambda: service.step(now + timedelta(seconds=30)))

    m = _scrape(client)
    assert value(m, "teufelsberg_info", mode="observe-only") == 1
    assert value(m, "teufelsberg_alert_level", site="default") == 4
    assert value(m, "teufelsberg_calibrating", site="default") == 1
    assert value(m, "teufelsberg_engine_updated_timestamp_seconds", site="default") is not None
    # one state is 1, the others 0
    states = {
        s: value(m, "teufelsberg_confidence", site="default", state=s)
        for s in ("ok", "degraded", "unknown")
    }
    assert sorted(states.values()) == [0, 0, 1]
    # every source reports its status and freshness
    assert value(m, "teufelsberg_source_status", source="echo", status="ok") == 1
    assert value(m, "teufelsberg_source_status", source="echo", status="stale") == 0
    assert value(m, "teufelsberg_source_expected_freshness_seconds", source="echo") == 60
    last = value(m, "teufelsberg_source_last_event_timestamp_seconds", source="canary")
    assert last is not None
    assert abs(last - now.timestamp()) < 600
    # the level changes waiting in the outbox
    assert (value(m, "teufelsberg_notifications_pending", channel="soc") or 0) >= 2
    assert value(m, "teufelsberg_notifications_failed", channel="soc") == 0
    assert m["teufelsberg_notification_last_delivered_timestamp_seconds"] == []
    # never personal data or secrets
    text = "\n".join(str(s) for s in m.values())
    assert "203.0.113.7" not in text
    assert "hooks.example" not in text
