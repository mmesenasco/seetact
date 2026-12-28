"""Evidence chain and vault (ADR 0012)."""

from __future__ import annotations

import asyncio

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker

from teufelsberg.db.models import AuditEntry, PersonalData
from teufelsberg.evidence.chain import GLOBAL_CHAIN, ensure_chain
from teufelsberg.evidence.errors import EvidenceImmutableError
from teufelsberg.evidence.verify import verify_chain
from teufelsberg.evidence.writer import EvidenceWriter
from teufelsberg.vault import PII, Vault

KEY = bytes.fromhex("11" * 32)


@pytest.fixture
async def writer(sessionmaker: async_sessionmaker) -> EvidenceWriter:  # type: ignore[type-arg]
    async with sessionmaker.begin() as s:
        await ensure_chain(s, GLOBAL_CHAIN)
    return EvidenceWriter(sessionmaker, Vault(KEY))


async def _append(w: EvidenceWriter, n: int, ip: str = "192.0.2.50") -> None:
    for i in range(n):
        await w.append_audit(
            chain_id=GLOBAL_CHAIN,
            site_id=None,
            actor_type="system",
            actor_id="system",
            action="test.event",
            subject=f"test:{i}",
            details={"i": i, "client_ip": PII("ip", ip)},
        )


async def test_append_and_verify(writer: EvidenceWriter, sessionmaker) -> None:  # type: ignore[no-untyped-def]
    await _append(writer, 3)
    result = await verify_chain(sessionmaker, GLOBAL_CHAIN)
    assert result.ok, result.error
    assert result.checked == 3


async def test_pii_is_tokenized_and_resolvable(writer: EvidenceWriter, sessionmaker) -> None:  # type: ignore[no-untyped-def]
    await _append(writer, 2)
    async with sessionmaker() as s:
        rows = (await s.execute(select(AuditEntry).order_by(AuditEntry.seq))).scalars().all()
        tokens = [r.details["client_ip"] for r in rows]
        assert all(t.startswith("pd:") for t in tokens)
        assert tokens[0] == tokens[1]  # stable pseudonym while the value is retained
        assert "192.0.2.50" not in str([r.details for r in rows])
        assert await writer.vault.resolve(s, tokens[0]) == "192.0.2.50"


async def test_erasure_anonymizes_without_breaking_chain(
    writer: EvidenceWriter, sessionmaker
) -> None:  # type: ignore[no-untyped-def]
    await _append(writer, 1)
    async with sessionmaker.begin() as s:
        row = (await s.execute(select(AuditEntry))).scalar_one()
        token = row.details["client_ip"]
        await writer.vault.erase(s, token)
    async with sessionmaker() as s:
        assert await writer.vault.resolve(s, token) is None
        pd = (await s.execute(select(PersonalData))).scalar_one()
        assert pd.value is None
        assert pd.lookup_hash is None
        assert pd.erased_at is not None
    assert (await verify_chain(sessionmaker, GLOBAL_CHAIN)).ok
    # A new occurrence of the same value gets a fresh token: no link to erased data.
    await _append(writer, 1)
    async with sessionmaker() as s:
        rows = (await s.execute(select(AuditEntry).order_by(AuditEntry.seq))).scalars().all()
        assert rows[1].details["client_ip"] != token


async def test_vault_lookup_hash_is_keyed(sessionmaker) -> None:  # type: ignore[no-untyped-def]
    async with sessionmaker.begin() as s:
        t1 = await Vault(KEY).tokenize(s, None, "ip", "198.51.100.1")
        t2 = await Vault(bytes.fromhex("22" * 32)).tokenize(s, None, "ip", "198.51.100.1")
    assert t1 != t2  # different key -> no lookup match
    async with sessionmaker() as s:
        hashes = [p.lookup_hash for p in (await s.execute(select(PersonalData))).scalars()]
        assert all(h and "198.51.100.1" not in h for h in hashes)


async def test_tampering_is_detected(writer: EvidenceWriter, sessionmaker) -> None:  # type: ignore[no-untyped-def]
    await _append(writer, 3)
    async with sessionmaker.begin() as s:
        await s.execute(
            text("UPDATE audit_entry SET action = 'forged' WHERE seq = 2 AND chain_id = :c"),
            {"c": GLOBAL_CHAIN},
        )
    result = await verify_chain(sessionmaker, GLOBAL_CHAIN)
    assert not result.ok
    assert result.first_error_seq == 2


async def test_deleted_middle_row_is_detected(writer: EvidenceWriter, sessionmaker) -> None:  # type: ignore[no-untyped-def]
    await _append(writer, 3)
    async with sessionmaker.begin() as s:
        await s.execute(text("DELETE FROM audit_entry WHERE seq = 2"))
    result = await verify_chain(sessionmaker, GLOBAL_CHAIN)
    assert not result.ok
    assert result.first_error_seq == 2


async def test_deleted_last_row_is_detected(writer: EvidenceWriter, sessionmaker) -> None:  # type: ignore[no-untyped-def]
    await _append(writer, 3)
    async with sessionmaker.begin() as s:
        await s.execute(text("DELETE FROM audit_entry WHERE seq = 3"))
    result = await verify_chain(sessionmaker, GLOBAL_CHAIN)
    assert not result.ok
    assert result.first_error_seq == 3


async def test_orm_update_and_delete_are_refused(writer: EvidenceWriter, sessionmaker) -> None:  # type: ignore[no-untyped-def]
    await _append(writer, 1)
    async with sessionmaker() as s:
        row = (await s.execute(select(AuditEntry))).scalar_one()
        row.action = "changed"
        with pytest.raises(EvidenceImmutableError):
            await s.flush()
        await s.rollback()
    async with sessionmaker() as s:
        row = (await s.execute(select(AuditEntry))).scalar_one()
        await s.delete(row)
        with pytest.raises(EvidenceImmutableError):
            await s.flush()


async def test_concurrent_appends_stay_linear(writer: EvidenceWriter, sessionmaker) -> None:  # type: ignore[no-untyped-def]
    n = 25

    async def one(i: int) -> None:
        await writer.append_audit(
            chain_id=GLOBAL_CHAIN,
            site_id=None,
            actor_type="system",
            actor_id="system",
            action="test.concurrent",
            subject=f"c:{i}",
            details={"i": i},
        )

    await asyncio.gather(*(one(i) for i in range(n)))
    async with sessionmaker() as s:
        seqs = sorted((await s.execute(select(AuditEntry.seq))).scalars())
    assert seqs == list(range(1, n + 1))
    assert (await verify_chain(sessionmaker, GLOBAL_CHAIN)).ok
