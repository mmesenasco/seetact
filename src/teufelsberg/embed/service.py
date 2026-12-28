# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The local helper model as a service (ADR 0064): off unless a person turns it on,
downloaded and checked then, and asked only for names the catalogues already hold.

Everything here fails quietly: when the model is off, missing, still loading or in
error, :meth:`LocalModel.closest` answers nothing and the exact search and trigrams
carry on alone. Vectors of a site's catalogue names are computed in the background
the first time they are needed after the names change, and kept in memory with the
model's identifier.
"""

from __future__ import annotations

import asyncio
import importlib.util
from collections.abc import Awaitable, Callable, Hashable, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from teufelsberg.embed.model import (
    BGE_SMALL,
    Embedder,
    ModelError,
    OnnxEmbedder,
    client,
    download,
    model_dir,
    verify,
)
from teufelsberg.logging import get_logger

if TYPE_CHECKING:
    import httpx2 as httpx

    from teufelsberg.settings_store import SettingsStore

log = get_logger(__name__)

State = Literal["off", "unavailable", "downloading", "loading", "ready", "failed"]
MIN_SIMILARITY = 0.6  # below, a suggestion is noise (unrelated words reach about 0.55)
MAX_QUERY = 200  # characters of a query
MAX_WAITING = 4  # queries waiting for the model; more are answered without it


def runtime_installed() -> bool:
    """Whether ``onnxruntime`` and ``numpy`` can be imported (the ``ml`` extra)."""
    return all(importlib.util.find_spec(m) is not None for m in ("onnxruntime", "numpy"))


class LocalModel:
    def __init__(
        self,
        data_dir: Path,
        store: SettingsStore | None,
        *,
        loader: Callable[[Path], Embedder] = OnnxEmbedder,
        fetch: Callable[[httpx.AsyncClient, Path], Awaitable[None]] = download,
        installed: Callable[[], bool] = runtime_installed,
    ) -> None:
        self.data_dir = data_dir
        self.store = store
        self.loader = loader
        self.fetch = fetch
        self.installed = installed
        self.state: State = "off"
        self.reason: str | None = None
        self.embedder: Embedder | None = None
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="local-model")
        self.task: asyncio.Task[None] | None = None
        self.vectors: dict[Hashable, tuple[tuple[Any, ...], Any]] = {}
        self.building: dict[Hashable, asyncio.Task[None]] = {}
        self.waiting = 0

    @property
    def directory(self) -> Path:
        return model_dir(self.data_dir)

    def enabled(self) -> bool:
        return self.store is not None and self.store.local_model()

    def status(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled(),
            "state": self.state,
            "reason": self.reason,
            "model": BGE_SMALL.repository,
            "revision": BGE_SMALL.revision,
            "license": BGE_SMALL.license,
            "size_bytes": sum(f.size for f in BGE_SMALL.files),
            "runtime_installed": self.installed(),
        }

    # --- turning it on and off --------------------------------------------------------

    def start(self) -> None:
        """At start: get ready if a person turned it on."""
        if self.enabled():
            self._spawn()

    async def set_enabled(self, value: bool, user_id: str) -> bool:
        if self.store is None:
            return False
        changed = await self.store.set_local_model(value, user_id)
        if value:
            self._spawn()
        else:
            self.disable()
        return changed

    def disable(self) -> None:
        """Off: the model is dropped from memory; its files stay for a later turn on."""
        if self.task is not None:
            self.task.cancel()
            self.task = None
        self.embedder = None
        self.vectors.clear()
        self.state, self.reason = "off", None

    def _spawn(self) -> None:
        if self.task is not None and not self.task.done():
            return
        self.task = asyncio.create_task(self.prepare(), name="local-model")

    async def prepare(self, http: httpx.AsyncClient | None = None) -> None:
        """Download what is missing, check it, load it. The reason of a failure stays
        on the page; nothing else depends on it."""
        if not self.installed():
            self.state = "unavailable"
            self.reason = "the model runtime (onnxruntime) is not installed"
            return
        try:
            if await asyncio.to_thread(verify, self.directory) is not None:
                self.state, self.reason = "downloading", None
                if http is None:
                    async with client() as own:
                        await self.fetch(own, self.data_dir)
                else:
                    await self.fetch(http, self.data_dir)
            wrong = await asyncio.to_thread(verify, self.directory)
            if wrong is not None:
                raise ModelError("hash_mismatch", wrong)
            self.state = "loading"
            loop = asyncio.get_running_loop()
            self.embedder = await loop.run_in_executor(self.executor, self.loader, self.directory)
            self.vectors.clear()
            self.state, self.reason = "ready", None
            log.info("local_model_ready", model=self.embedder.id)
        except asyncio.CancelledError:
            raise
        except ModelError as exc:
            self.state, self.reason = "failed", str(exc)
            log.warning("local_model_failed", code=exc.code, reason=str(exc))
        except Exception as exc:  # a broken file or runtime: the search goes on without
            self.state, self.reason = (
                "failed",
                f"the model could not be loaded ({type(exc).__name__})",
            )
            log.exception("local_model_failed")

    # --- suggestions -------------------------------------------------------------------

    async def closest(
        self,
        key: Hashable,
        stamp: tuple[Any, ...],
        names: Sequence[tuple[str, str]],
        q: str,
        limit: int,
    ) -> list[tuple[str, str]]:
        """The names closest to ``q`` by meaning, at most ``limit``, each one of
        ``names``. Nothing while the model is not ready, while the names' vectors are
        being computed, or when too many queries wait."""
        embedder = self.embedder
        if self.state != "ready" or embedder is None or not names or limit <= 0:
            return []
        stored = self.vectors.get(key)
        if stored is None or stored[0] != (stamp, embedder.id):
            self._build(key, stamp, names, embedder)
            return []
        if self.waiting >= MAX_WAITING:
            return []
        self.waiting += 1
        try:
            loop = asyncio.get_running_loop()
            scores = await loop.run_in_executor(
                self.executor, embedder.scores, stored[1], q[:MAX_QUERY]
            )
        except Exception:
            log.exception("local_model_query_failed")
            return []
        finally:
            self.waiting -= 1
        order = sorted(range(len(names)), key=lambda i: -scores[i])
        return [names[i] for i in order[:limit] if scores[i] >= MIN_SIMILARITY]

    def _build(
        self,
        key: Hashable,
        stamp: tuple[Any, ...],
        names: Sequence[tuple[str, str]],
        embedder: Embedder,
    ) -> None:
        running = self.building.get(key)
        if running is not None and not running.done():
            return
        texts = [f"{v} {p}" for v, p in names]

        async def go() -> None:
            try:
                loop = asyncio.get_running_loop()
                matrix = await loop.run_in_executor(self.executor, embedder.embed, texts)
                if self.embedder is embedder:
                    self.vectors[key] = ((stamp, embedder.id), matrix)
            except Exception:
                log.exception("local_model_vectors_failed")

        self.building[key] = asyncio.create_task(go(), name="local-model-vectors")

    async def wait_built(self) -> None:
        """For tests and the command line: until the vectors being computed are done."""
        tasks = [t for t in self.building.values() if not t.done()]
        if tasks:
            await asyncio.gather(*tasks)

    def close(self) -> None:
        self.disable()
        for task in self.building.values():
            task.cancel()
        self.executor.shutdown(wait=False, cancel_futures=True)
