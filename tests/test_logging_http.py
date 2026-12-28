"""No request URL reaches the logs: a key in a provider's address must stay secret."""

from __future__ import annotations

import asyncio
import logging

import httpx2 as httpx
import pytest

from teufelsberg.logging import configure_logging

SECRET = "k3y-that-must-not-leak"


def test_a_key_in_a_url_is_not_logged(capsys: pytest.CaptureFixture[str]) -> None:
    root = logging.getLogger()
    saved = (list(root.handlers), root.level)
    try:
        configure_logging("INFO")
        transport = httpx.MockTransport(lambda request: httpx.Response(200, content=b"ok"))

        async def go() -> None:
            async with httpx.AsyncClient(transport=transport) as http:
                await http.get(f"https://feeds.example/export/{SECRET}/full.csv?key={SECRET}")

        asyncio.run(go())
        logging.getLogger("teufelsberg.test").info("still logging")
        out = capsys.readouterr().out
        assert "still logging" in out
        assert SECRET not in out
    finally:
        root.handlers[:], level = saved
        root.setLevel(level)
