"""Anchoring (ADR 0065): the sentinel asks, in its reply, for the hash of an entry it saw
as a head before; seetact answers on its next heartbeat. A chain rebuilt with a
consistent head still has another hash at that entry."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from sqlalchemy import select, text
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry
from teufelsberg.evidence.chain import GLOBAL_CHAIN, compute_hash
from teufelsberg.sentinel.config import SentinelSettings
from teufelsberg.sentinel.protocol import SIGNATURE_HEADER, TIMESTAMP_HEADER, sign, verify
from teufelsberg.sentinel.service import Sentinel, create_sentinel_app

from .ingest_support import call, quiet_sentinel, runtime_of
from .test_sentinel import HEAD_A, HEAD_B, SECRET, Clock, Hook, heartbeat

HEAD_C = "c" * 64


@pytest.fixture
def made(tmp_path: Path) -> tuple[Sentinel, Clock, Hook]:
    (tmp_path / "s").write_text(SECRET, encoding="utf-8")
    (tmp_path / "h").write_text("hook-secret-of-the-team-0123456", encoding="utf-8")
    cfg = SentinelSettings(
        secret_file=tmp_path / "s",
        state_dir=tmp_path / "state",
        channels=[
            {"name": "team", "url": "https://hooks.example.com/x", "secret_file": tmp_path / "h"}
        ],
    )
    clock, hook = Clock(), Hook()
    return Sentinel(cfg, transport=httpx.MockTransport(hook.handler), clock=clock), clock, hook


async def _beat(sentinel: Sentinel, clock: Clock, body: bytes) -> dict[str, Any]:
    stamp = str(int(clock.now.timestamp()))
    status, reply, headers = await sentinel.handle(body, stamp, sign(SECRET.encode(), stamp, body))
    assert status == 200
    assert reply is not None
    assert verify(
        SECRET.encode(),
        headers[TIMESTAMP_HEADER],
        reply,
        headers[SIGNATURE_HEADER],
        float(headers[TIMESTAMP_HEADER]),
    )
    return json.loads(reply)  # type: ignore[no-any-return]


async def _asked(made: tuple[Sentinel, Clock, Hook]) -> dict[str, Any]:
    sentinel, clock, _hook = made
    await _beat(sentinel, clock, heartbeat(0, chains={"global": (10, HEAD_A)}))
    clock.advance(600)
    reply = await _beat(sentinel, clock, heartbeat(1, chains={"global": (12, HEAD_C)}))
    (question,) = reply["ask"]
    return question  # type: ignore[no-any-return]


async def test_the_sentinel_asks_about_a_head_it_saw_before(
    made: tuple[Sentinel, Clock, Hook],
) -> None:
    assert await _asked(made) == {"chain": "global", "seq": 10}  # not the current head


async def test_a_right_answer_is_quiet(made: tuple[Sentinel, Clock, Hook]) -> None:
    sentinel, clock, hook = made
    await _asked(made)
    clock.advance(60)
    answers = [{"chain": "global", "seq": 10, "hash": HEAD_A}]
    await _beat(sentinel, clock, heartbeat(2, chains={"global": (12, HEAD_C)}, answers=answers))
    assert hook.received == []
    assert sentinel.state.asked == []


async def test_another_hash_means_the_chain_was_rebuilt(made: tuple[Sentinel, Clock, Hook]) -> None:
    sentinel, clock, hook = made
    await _asked(made)
    answers = [{"chain": "global", "seq": 10, "hash": HEAD_B}]
    await _beat(sentinel, clock, heartbeat(2, chains={"global": (12, HEAD_C)}, answers=answers))
    assert hook.kinds() == ["chain_history_rewritten"]


async def test_a_missing_entry_is_an_alarm_unless_retention_removed_it(
    made: tuple[Sentinel, Clock, Hook],
) -> None:
    sentinel, clock, hook = made
    await _asked(made)
    gone = [{"chain": "global", "seq": 10, "hash": None, "truncated": True}]
    await _beat(sentinel, clock, heartbeat(2, chains={"global": (12, HEAD_C)}, answers=gone))
    assert hook.received == []
    clock.advance(600)
    reply = await _beat(sentinel, clock, heartbeat(3, chains={"global": (12, HEAD_C)}))
    assert reply["ask"] == [{"chain": "global", "seq": 10}]  # still sampled: asked again
    missing = [{"chain": "global", "seq": 10, "hash": None}]
    await _beat(sentinel, clock, heartbeat(4, chains={"global": (12, HEAD_C)}, answers=missing))
    assert hook.kinds() == ["chain_entry_missing"]


async def test_three_heartbeats_without_an_answer(made: tuple[Sentinel, Clock, Hook]) -> None:
    sentinel, clock, hook = made
    await _asked(made)
    for n in range(2, 5):
        await _beat(sentinel, clock, heartbeat(n, chains={"global": (12, HEAD_C)}))
    assert hook.kinds() == ["unanswered"]
    clock.advance(600)
    reply = await _beat(sentinel, clock, heartbeat(5, chains={"global": (12, HEAD_C)}))
    (q,) = reply["ask"]
    answers = [{"chain": q["chain"], "seq": q["seq"], "hash": HEAD_A}]
    await _beat(sentinel, clock, heartbeat(6, chains={"global": (12, HEAD_C)}, answers=answers))
    assert hook.kinds() == ["unanswered", "answering"]


async def test_samples_last_a_week(made: tuple[Sentinel, Clock, Hook]) -> None:
    sentinel, clock, _hook = made
    await _beat(sentinel, clock, heartbeat(0, chains={"global": (10, HEAD_A)}))
    clock.advance(8 * 24 * 3600)
    reply = await _beat(
        sentinel, clock, heartbeat(0, boot="boot-0002", chains={"global": (20, HEAD_C)})
    )
    assert reply["ask"] == []  # the old head is forgotten; the current one is never asked
    assert [s[0] for s in sentinel.state.samples["global"]] == [20]


# --- seetact's side, and both together ---------------------------------------------------


@pytest.fixture
def linked(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    settings = make_settings(sentinel={"url": "http://sentinel:8090/heartbeat", "secret": SECRET})
    with TestClient(create_app(settings), client=("192.0.2.10", 1)) as client:
        yield quiet_sentinel(client)


def _send(client: TestClient, transport: httpx.AsyncBaseTransport) -> str | None:
    link = runtime_of(client).sentinel_link
    assert link is not None
    link.transport = transport
    return call(client, lambda: link.send(datetime.now(UTC)))  # type: ignore[no-any-return]


def test_seetact_answers_a_signed_question_and_ignores_an_unsigned_one(linked: TestClient) -> None:
    async def head() -> tuple[int, str]:
        async with runtime_of(linked).sessionmaker() as s:
            row = await s.scalar(
                select(AuditEntry)
                .where(AuditEntry.chain_id == GLOBAL_CHAIN)
                .order_by(AuditEntry.seq)
            )
            assert row is not None
            return row.seq, row.row_hash

    seq, row_hash = call(linked, head)
    bodies: list[dict[str, Any]] = []
    ask = json.dumps(
        {"schema": "teufelsberg.sentinel-reply/1", "ask": [{"chain": GLOBAL_CHAIN, "seq": seq}]}
    ).encode()

    def signed(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        stamp = str(int(datetime.now(UTC).timestamp()))
        return httpx.Response(
            200,
            content=ask,
            headers={TIMESTAMP_HEADER: stamp, SIGNATURE_HEADER: sign(SECRET.encode(), stamp, ask)},
        )

    def unsigned(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return httpx.Response(200, content=ask)

    assert _send(linked, httpx.MockTransport(unsigned)) is None
    assert _send(linked, httpx.MockTransport(unsigned)) is None
    assert bodies[-1]["answers"] == []  # an unsigned reply asks nothing
    assert _send(linked, httpx.MockTransport(signed)) is None
    assert _send(linked, httpx.MockTransport(signed)) is None
    assert bodies[-1]["answers"] == [{"chain": GLOBAL_CHAIN, "seq": seq, "hash": row_hash}]


async def _rebuild_global(client: TestClient, seq: int) -> None:
    """An attacker with the database rewrites an entry and recomputes the chain after it,
    so that the head is consistent again."""
    sm = runtime_of(client).sessionmaker
    async with sm() as s:
        rows = (
            await s.scalars(
                select(AuditEntry)
                .where(AuditEntry.chain_id == GLOBAL_CHAIN)
                .order_by(AuditEntry.seq)
            )
        ).all()
        for row in rows:
            s.expunge(row)
    changed: list[tuple[str, str, str, dict[str, Any]]] = []
    prev = None
    for row in rows:
        if row.seq == seq:
            row.details = {**(row.details or {}), "rewritten": True}
        if row.seq >= seq:
            assert prev is not None
            row.prev_hash = prev
            row.row_hash = compute_hash(prev, row)
            changed.append((row.id, row.prev_hash, row.row_hash, row.details))
        prev = row.row_hash
    async with sm.begin() as s:  # behind the application's back, as with database access
        for row_id, p, h, d in changed:
            await s.execute(
                text("UPDATE audit_entry SET prev_hash=:p, row_hash=:h, details=:d WHERE id=:i"),
                {"p": p, "h": h, "d": json.dumps(d), "i": row_id},
            )
        await s.execute(
            text("UPDATE chain_head SET head_hash=:h WHERE chain_id=:c"),
            {"h": rows[-1].row_hash, "c": GLOBAL_CHAIN},
        )


def test_a_rebuilt_chain_with_a_consistent_head_is_caught(
    linked: TestClient, tmp_path: Path
) -> None:
    (tmp_path / "s").write_text(SECRET, encoding="utf-8")
    (tmp_path / "h").write_text("hook-secret-of-the-team-0123456", encoding="utf-8")
    hook = Hook()
    sentinel = Sentinel(
        SentinelSettings(
            secret_file=tmp_path / "s",
            state_dir=tmp_path / "state",
            channels=[
                {
                    "name": "team",
                    "url": "https://hooks.example.com/x",
                    "secret_file": tmp_path / "h",
                }
            ],
        ),
        transport=httpx.MockTransport(hook.handler),
    )
    transport = httpx.ASGITransport(app=create_sentinel_app(sentinel, loop=False))
    rt = runtime_of(linked)
    assert _send(linked, transport) is None  # the sentinel samples the head
    sampled = sentinel.state.samples[GLOBAL_CHAIN][0][0]
    for n in range(3):  # the chain grows
        call(
            linked,
            lambda n=n: rt.writer.append_audit(
                chain_id=GLOBAL_CHAIN,
                site_id=None,
                actor_type="system",
                actor_id="system",
                action="test.entry",
                subject="test",
                details={"n": n},
            ),
        )
    call(linked, lambda: _rebuild_global(linked, sampled))
    assert _send(linked, transport) is None  # the head looks fine; a question comes back
    assert sentinel.state.asked
    assert _send(linked, transport) is None  # the answer
    assert "chain_history_rewritten" in hook.kinds()
    assert "chain_rewritten" not in hook.kinds()  # the head alone could not tell
