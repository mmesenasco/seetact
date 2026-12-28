"""Shamir's secret sharing over GF(256), 2 of 3 (ADR 0069)."""

from __future__ import annotations

import itertools
import secrets

import pytest

from teufelsberg.shares import (
    Share,
    ShareError,
    combine,
    decode,
    encode,
    gf_inv,
    gf_mul,
    split,
)

KEY = bytes.fromhex("11" * 32)  # test-only key


def test_the_field_is_the_aes_field() -> None:
    # FIPS-197, 4.2: {57} x {83} = {c1}, {57} x {13} = {fe}
    assert gf_mul(0x57, 0x83) == 0xC1
    assert gf_mul(0x57, 0x13) == 0xFE
    # {53} and {ca} are inverses in it
    assert gf_inv(0x53) == 0xCA
    for a in range(1, 256):
        assert gf_mul(a, gf_inv(a)) == 1
    with pytest.raises(ZeroDivisionError):
        gf_inv(0)


def test_any_two_shares_rebuild_the_key() -> None:
    for _ in range(20):
        key = secrets.token_bytes(32)
        shares = split(key)
        assert [s.x for s in shares] == [1, 2, 3]
        for pair in itertools.permutations(shares, 2):
            assert combine(list(pair)) == key
        assert combine(shares) == key  # three work too


def test_one_share_is_not_enough_and_says_nothing() -> None:
    shares = split(KEY)
    with pytest.raises(ShareError, match="two"):
        combine([shares[0]])
    # a share is the key masked by a random byte per position: no byte of the key shows
    for s in shares:
        assert s.data != KEY
    # the same key split again gives other shares
    assert {s.data for s in split(KEY)}.isdisjoint({s.data for s in shares})


def test_known_vector() -> None:
    """Fixed coefficients: f(x) = secret + c*x, per byte, in GF(256)."""
    secret, coeff = bytes([0x00, 0x7F, 0xFF]), bytes([0x01, 0x80, 0x02])
    shares = split(secret, coefficients=coeff)
    expect = [
        bytes(s ^ gf_mul(c, x) for s, c in zip(secret, coeff, strict=True)) for x in (1, 2, 3)
    ]
    assert [s.data for s in shares] == expect
    assert combine([shares[2], shares[0]]) == secret


def test_shares_travel_as_text_with_a_check() -> None:
    a, _b, c = split(KEY)
    text = encode(a, KEY)
    assert text.startswith("seetact-share-1-A-")
    assert KEY.hex() not in text
    back, check = decode(text)
    assert back == a
    assert combine([back, decode(encode(c, KEY))[0]], check=check) == KEY
    with pytest.raises(ShareError, match="not a seetact vault share"):
        decode("hello")
    with pytest.raises(ShareError, match="damaged"):
        decode(text[:-3] + ("000" if not text.endswith("000") else "111"))


def test_shares_of_another_split_are_refused() -> None:
    a1, _b1, _c1 = split(KEY)
    _a2, b2, _c2 = split(bytes.fromhex("22" * 32))
    check1 = decode(encode(a1, KEY))[1]
    with pytest.raises(ShareError, match="do not belong together"):
        combine([a1, b2], check=check1)
    with pytest.raises(ShareError, match="same share"):
        combine([a1, Share(1, a1.data)])
