# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The helper model's files: what they are, where they live, how they are checked,
downloaded and installed (ADR 0064, points 2 and 3), and the model itself.

The files come from one pinned revision of the model's repository and must have the
SHA-256 written here; anything else is deleted. ``onnxruntime`` and ``numpy`` are
imported only when the model is loaded, so seetact runs without them.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol
from urllib.parse import urljoin, urlsplit

import httpx2 as httpx

from teufelsberg.embed.tokenizer import WordPiece

if TYPE_CHECKING:
    from collections.abc import Sequence


@dataclass(frozen=True)
class ModelFile:
    path: str  # in the repository
    name: str  # on disk
    sha256: str
    size: int


@dataclass(frozen=True)
class ModelSpec:
    id: str
    repository: str
    revision: str
    license: str
    files: tuple[ModelFile, ...]
    query_prefix: str  # what the model expects before a query, not before a passage

    def url(self, f: ModelFile) -> str:
        return f"https://huggingface.co/{self.repository}/resolve/{self.revision}/{f.path}"


BGE_SMALL = ModelSpec(
    id="bge-small-en-v1.5",
    repository="BAAI/bge-small-en-v1.5",
    revision="5c38ec7c405ec4b44b94cc5a9bb96e735b38267a",
    license="MIT",
    files=(
        ModelFile(
            "onnx/model.onnx",
            "model.onnx",
            "828e1496d7fabb79cfa4dcd84fa38625c0d3d21da474a00f08db0f559940cf35",
            133_093_490,
        ),
        ModelFile(
            "vocab.txt",
            "vocab.txt",
            "07eced375cec144d27c900241f3e339478dec958f92fddbc551f295c992038a3",
            231_508,
        ),
    ),
    query_prefix="Represent this sentence for searching relevant passages: ",
)

# Hugging Face answers a file with a redirect to its own download hosts; nothing else
# is followed, and no credential is ever sent.
ALLOWED_HOSTS = ("huggingface.co", ".huggingface.co", ".hf.co")
MAX_REDIRECTS = 5
TIMEOUT_S = 120.0


class ModelError(Exception):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


def _current(spec: ModelSpec | None) -> ModelSpec:
    return spec if spec is not None else BGE_SMALL


def model_dir(data_dir: Path, spec: ModelSpec | None = None) -> Path:
    return data_dir / "models" / _current(spec).id


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify(directory: Path, spec: ModelSpec | None = None) -> str | None:
    """None when every file is there with its hash, else what is wrong."""
    for f in _current(spec).files:
        path = directory / f.name
        if not path.is_file():
            return f"{f.name} is missing"
        if path.stat().st_size != f.size or _sha256(path) != f.sha256:
            return f"{f.name} is not the expected file (SHA-256 differs)"
    return None


def install_from(source: Path, data_dir: Path, spec: ModelSpec | None = None) -> None:
    """Copy the files of an offline copy, checked, into the data directory. ``source``
    holds them by their names on disk (``model.onnx``, ``vocab.txt``) or by their paths
    in the repository (``onnx/model.onnx``)."""
    spec = _current(spec)
    target = model_dir(data_dir, spec)
    target.mkdir(parents=True, exist_ok=True)
    for f in spec.files:
        found = next((p for p in (source / f.name, source / f.path) if p.is_file()), None)
        if found is None:
            raise ModelError("missing", f"{f.name} is not in {source}")
        part = target / f"{f.name}.part"
        shutil.copyfile(found, part)
        if part.stat().st_size != f.size or _sha256(part) != f.sha256:
            part.unlink()
            raise ModelError("hash_mismatch", f"{found} is not the expected file")
        os.replace(part, target / f.name)


def _allowed(url: str) -> bool:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    return parts.scheme == "https" and any(
        host == h if not h.startswith(".") else host.endswith(h) for h in ALLOWED_HOSTS
    )


async def download(http: httpx.AsyncClient, data_dir: Path, spec: ModelSpec = BGE_SMALL) -> None:
    """Fetch the files of the pinned revision and keep them only if their hashes match.
    Redirects are followed by hand, only to Hugging Face's own hosts."""
    spec = _current(spec)
    target = model_dir(data_dir, spec)
    target.mkdir(parents=True, exist_ok=True)
    for f in spec.files:
        final = target / f.name
        if final.is_file() and final.stat().st_size == f.size and _sha256(final) == f.sha256:
            continue
        part = target / f"{f.name}.part"
        try:
            await _fetch(http, spec.url(f), part, f)
            if _sha256(part) != f.sha256:
                raise ModelError(
                    "hash_mismatch", f"{f.name}: the download is not the expected file"
                )
            os.replace(part, final)
        finally:
            with contextlib.suppress(OSError):
                part.unlink()


async def _fetch(http: httpx.AsyncClient, url: str, part: Path, f: ModelFile) -> None:
    for _hop in range(MAX_REDIRECTS + 1):
        if not _allowed(url):
            raise ModelError("redirect_refused", "a redirect led outside Hugging Face")
        try:
            async with http.stream("GET", url) as response:
                if response.status_code in (301, 302, 303, 307, 308):
                    url = urljoin(url, response.headers.get("location", ""))
                    continue
                if response.status_code != 200:
                    raise ModelError("http_error", f"HTTP {response.status_code} from Hugging Face")
                size = 0
                with part.open("wb") as out:
                    async for chunk in response.aiter_bytes():
                        size += len(chunk)
                        if size > f.size:
                            raise ModelError("too_large", f"{f.name}: larger than expected")
                        out.write(chunk)
                return
        except httpx.HTTPError as exc:
            raise ModelError(
                "unreachable", f"Hugging Face could not be reached: {type(exc).__name__}"
            ) from exc
    raise ModelError("redirect_refused", "too many redirects")


def client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=TIMEOUT_S, follow_redirects=False, headers={"User-Agent": "seetact-model"}
    )


class Embedder(Protocol):
    id: str

    def embed(self, texts: Sequence[str]) -> Any:
        """The vectors of catalogue names, in whatever form :meth:`scores` reads."""

    def scores(self, vectors: Any, query: str) -> list[float]:
        """How close ``query`` is to each of ``vectors``, from -1 to 1."""


class OnnxEmbedder:
    """The model through ``onnxruntime``, on one thread: the CLS vector, normalised."""

    BATCH = 64

    def __init__(self, directory: Path, spec: ModelSpec = BGE_SMALL) -> None:
        import onnxruntime as ort  # the optional extra: imported only here

        options = ort.SessionOptions()
        options.intra_op_num_threads = 1
        options.inter_op_num_threads = 1
        self.id = f"{spec.id}@{spec.revision[:12]}"
        self.spec = spec
        self.tokenizer = WordPiece.from_file(directory / "vocab.txt")
        self.session = ort.InferenceSession(
            str(directory / "model.onnx"), options, providers=["CPUExecutionProvider"]
        )
        self.inputs = {i.name for i in self.session.get_inputs()}

    def embed(self, texts: Sequence[str]) -> Any:
        return self._vectors(texts, "")

    def scores(self, vectors: Any, query: str) -> list[float]:
        return [float(x) for x in vectors @ self._vectors([query], self.spec.query_prefix)[0]]

    def _vectors(self, texts: Sequence[str], prefix: str) -> Any:
        import numpy as np

        out = []
        for start in range(0, len(texts), self.BATCH):
            encoded = [self.tokenizer.encode(prefix + t) for t in texts[start : start + self.BATCH]]
            width = max(len(e) for e in encoded)
            ids = np.full((len(encoded), width), self.tokenizer.pad, dtype=np.int64)
            mask = np.zeros((len(encoded), width), dtype=np.int64)
            for row, e in enumerate(encoded):
                ids[row, : len(e)] = e
                mask[row, : len(e)] = 1
            feeds = {"input_ids": ids, "attention_mask": mask}
            if "token_type_ids" in self.inputs:
                feeds["token_type_ids"] = np.zeros_like(ids)
            cls = self.session.run(None, feeds)[0][:, 0]
            out.append(cls / np.linalg.norm(cls, axis=1, keepdims=True))
        return np.vstack(out) if out else np.zeros((0, 1))
