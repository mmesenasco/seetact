"""Vault values sealed at rest (ADR 0068): no IP, name or account in clear in the database."""

from __future__ import annotations

import asyncio

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg.config import Settings
from teufelsberg.db.engine import make_engine, make_sessionmaker
from teufelsberg.db.models import PersonalData, VaultMeta
from teufelsberg.vault import Vault, adopt, rotate, seal_clear_values

KEY_A = bytes.fromhex("11" * 32)  # test-only keys
KEY_B = bytes.fromhex("22" * 32)


@pytest.fixture
def sm(settings: Settings) -> async_sessionmaker[AsyncSession]:
    return make_sessionmaker(make_engine(settings))


def run(coro):  # type: ignore[no-untyped-def]
    return asyncio.run(coro)


async def _raw_values(sm: async_sessionmaker[AsyncSession]) -> list[str | None]:
    async with sm() as s:
        return [r[0] for r in (await s.execute(text("SELECT value FROM personal_data"))).all()]


def test_a_value_is_stored_sealed_and_read_back(sm: async_sessionmaker[AsyncSession]) -> None:
    vault = Vault(KEY_A)

    async def go() -> None:
        async with sm.begin() as s:
            ref = await vault.tokenize(s, None, "ip", "192.0.2.10")
            again = await vault.tokenize(s, None, "ip", "192.0.2.10")
            assert again == ref  # the same value keeps its token
        raw = await _raw_values(sm)
        assert raw
        assert all(v is not None and "192.0.2.10" not in v for v in raw)
        async with sm() as s:
            assert await vault.resolve(s, ref) == "192.0.2.10"
            row = await s.get(PersonalData, ref.removeprefix("pd:"))
            assert row is not None
            assert row.sealed is True

    run(go())


def test_a_sealed_value_is_bound_to_its_row(sm: async_sessionmaker[AsyncSession]) -> None:
    """Copying a sealed value into another row does not reveal it there."""
    vault = Vault(KEY_A)

    async def go() -> None:
        async with sm.begin() as s:
            a = await vault.tokenize(s, None, "username", "alice")
            b = await vault.tokenize(s, None, "username", "bob")
            row_a = await s.get(PersonalData, a.removeprefix("pd:"))
            row_b = await s.get(PersonalData, b.removeprefix("pd:"))
            assert row_a is not None
            assert row_b is not None
            row_b.value = row_a.value
        async with sm() as s:
            assert await vault.resolve(s, a) == "alice"
            assert await vault.resolve(s, b) is None

    run(go())


def test_values_written_in_clear_before_are_sealed(sm: async_sessionmaker[AsyncSession]) -> None:
    vault = Vault(KEY_A)

    async def go() -> None:
        async with sm.begin() as s:
            s.add(
                PersonalData(
                    token="ab" * 16,
                    site_id=None,
                    kind="ip",
                    value="198.51.100.7",
                    lookup_hash=vault.keyed_hash("-", "ip", "198.51.100.7"),
                )
            )
        async with sm() as s:  # still readable before the start-up step
            assert await vault.resolve(s, "pd:" + "ab" * 16) == "198.51.100.7"
        assert await seal_clear_values(sm, vault) == 1
        assert await seal_clear_values(sm, vault) == 0  # once
        assert "198.51.100.7" not in str(await _raw_values(sm))
        async with sm() as s:
            assert await vault.resolve(s, "pd:" + "ab" * 16) == "198.51.100.7"

    run(go())


def test_rotation_seals_again_with_the_new_key(sm: async_sessionmaker[AsyncSession]) -> None:
    old, new = Vault(KEY_A), Vault(KEY_B)

    async def go() -> None:
        async with sm.begin() as s:
            s.add(VaultMeta(id=1, key_check=old.key_check()))
            ref = await old.tokenize(s, None, "username", "alice")
        before = await _raw_values(sm)
        async with sm.begin() as s:
            assert await rotate(s, old, new) == 1
        assert await _raw_values(sm) != before
        async with sm() as s:
            assert await new.resolve(s, ref) == "alice"
            assert await old.resolve(s, ref) is None
        async with sm.begin() as s:  # the same value, the same token, with the new key
            assert await new.tokenize(s, None, "username", "alice") == ref

    run(go())


def test_adopting_another_key_erases_what_it_cannot_open(
    sm: async_sessionmaker[AsyncSession],
) -> None:
    """The old key is lost: its sealed values are gone for good, like an erasure; the
    tokens and the evidence stay."""
    lost, kept = Vault(KEY_A), Vault(KEY_B)

    async def go() -> None:
        async with sm.begin() as s:
            ref = await lost.tokenize(s, None, "username", "alice")
        async with sm.begin() as s:
            assert await adopt(s, kept) == (0, 1)  # none re-indexed, one erased
        async with sm() as s:
            row = await s.get(PersonalData, ref.removeprefix("pd:"))
            assert row is not None
            assert row.value is None
            assert row.erased_at is not None
            assert row.lookup_hash is None
            assert await kept.resolve(s, ref) is None

    run(go())
