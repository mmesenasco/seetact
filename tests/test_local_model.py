"""The local helper model (ADR 0064): our tokenizer, the files and their checks, the
download, the service that fails quietly, and its suggestions in the name search.

The suite never loads the real model: a fake embedder ranks names by shared words.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.db.models import AuditEntry
from teufelsberg.embed import model as model_mod
from teufelsberg.embed.model import ModelError, ModelFile, ModelSpec, install_from, verify
from teufelsberg.embed.service import LocalModel
from teufelsberg.embed.tokenizer import WordPiece, words

from .ingest_support import call, runtime_of
from .test_catalogue_names import _client
from .test_inventory_items_api import _names, make_client  # noqa: F401 - the fixture

# --- the tokenizer ----------------------------------------------------------------------

VOCAB = ["[PAD]", "[UNK]", "[CLS]", "[SEP]", "forti", "##gate", "##os", "cafe", "-", "日", "本"]


def test_words_follow_the_bert_rules() -> None:
    assert words("FortiGate-60F") == ["fortigate", "-", "60f"]
    assert words("Café\tZürich") == ["cafe", "zurich"]
    assert words("a\x00b​c") == ["abc"]  # control and format characters dropped
    assert words("日本") == ["日", "本"]  # CJK characters stand alone


def test_pieces_are_the_longest_in_the_vocabulary() -> None:
    wp = WordPiece({p: i for i, p in enumerate(VOCAB)})
    assert wp.encode("FortiGate") == [2, 4, 5, 3]
    assert wp.encode("FortiOS - Café") == [2, 4, 6, 8, 7, 3]
    assert wp.encode("zzz") == [2, 1, 3]  # no piece: [UNK]
    assert wp.encode("forti " * 100, max_length=8) == [2, 4, 4, 4, 4, 4, 4, 3]


def test_the_vocabulary_is_read_by_line(tmp_path: Path) -> None:
    (tmp_path / "vocab.txt").write_text("\n".join(VOCAB) + "\n", encoding="utf-8")
    assert WordPiece.from_file(tmp_path / "vocab.txt").encode("日本") == [2, 9, 10, 3]


# --- files ----------------------------------------------------------------------------


def _spec(files: dict[str, bytes]) -> ModelSpec:
    return ModelSpec(
        id="tiny",
        repository="acme/tiny",
        revision="0" * 40,
        license="MIT",
        files=tuple(
            ModelFile(
                f"onnx/{n}" if n.endswith(".onnx") else n, n, hashlib.sha256(b).hexdigest(), len(b)
            )
            for n, b in files.items()
        ),
        query_prefix="",
    )


FILES = {"model.onnx": b"weights" * 10, "vocab.txt": b"[UNK]\n[CLS]\n[SEP]\n"}


def test_an_offline_copy_is_checked_before_it_is_installed(tmp_path: Path) -> None:
    spec = _spec(FILES)
    src = tmp_path / "src"
    (src / "onnx").mkdir(parents=True)
    (src / "onnx" / "model.onnx").write_bytes(FILES["model.onnx"])  # by repository path
    (src / "vocab.txt").write_bytes(FILES["vocab.txt"])
    data = tmp_path / "data"
    install_from(src, data, spec)
    assert verify(data / "models" / "tiny", spec) is None
    (src / "vocab.txt").write_bytes(b"something else")
    with pytest.raises(ModelError) as exc:
        install_from(src, tmp_path / "other", spec)
    assert exc.value.code == "hash_mismatch"
    assert not list((tmp_path / "other" / "models" / "tiny").glob("vocab.txt*"))
    (data / "models" / "tiny" / "model.onnx").write_bytes(b"tampered")
    assert "model.onnx" in (verify(data / "models" / "tiny", spec) or "")


def test_the_pinned_model_is_bge_small_under_mit() -> None:
    spec = model_mod.BGE_SMALL
    assert spec.license == "MIT"
    assert len(spec.revision) == 40
    assert {f.name for f in spec.files} == {"model.onnx", "vocab.txt"}
    assert all(len(f.sha256) == 64 for f in spec.files)
    assert spec.url(spec.files[0]).startswith("https://huggingface.co/BAAI/bge-small-en-v1.5/")


# --- download -------------------------------------------------------------------------


def _hub(redirect_to: str = "https://cdn.hf.co/x", body: dict[str, bytes] | None = None) -> Any:
    served = body or FILES
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        assert "authorization" not in request.headers
        if request.url.host == "huggingface.co":
            name = request.url.path.rsplit("/", 1)[-1]
            return httpx.Response(302, headers={"location": f"{redirect_to}/{name}"})
        name = request.url.path.rsplit("/", 1)[-1]
        return httpx.Response(200, content=served[name])

    return handler, seen


def _http(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=False)


async def test_a_download_follows_hugging_face_only_and_checks_hashes(tmp_path: Path) -> None:
    spec = _spec(FILES)
    handler, seen = _hub()
    async with _http(handler) as http:
        await model_mod.download(http, tmp_path, spec)
    assert verify(tmp_path / "models" / "tiny", spec) is None
    assert any("cdn.hf.co" in u for u in seen)
    # already there: nothing fetched again
    seen.clear()
    async with _http(handler) as http:
        await model_mod.download(http, tmp_path, spec)
    assert seen == []


async def test_a_redirect_elsewhere_is_refused(tmp_path: Path) -> None:
    handler, _ = _hub(redirect_to="https://evil.example")
    async with _http(handler) as http:
        with pytest.raises(ModelError) as exc:
            await model_mod.download(http, tmp_path, _spec(FILES))
    assert exc.value.code == "redirect_refused"


async def test_a_wrong_or_oversized_file_is_not_kept(tmp_path: Path) -> None:
    spec = _spec(FILES)
    handler, _ = _hub(body={**FILES, "vocab.txt": b"[UNK]\n[CLS]\n[SEQ]\n"})
    async with _http(handler) as http:
        with pytest.raises(ModelError) as exc:
            await model_mod.download(http, tmp_path, spec)
    assert exc.value.code == "hash_mismatch"
    assert not list((tmp_path / "models" / "tiny").glob("vocab.txt*"))
    handler, _ = _hub(body={**FILES, "model.onnx": FILES["model.onnx"] + b"more"})
    async with _http(handler) as http:
        with pytest.raises(ModelError) as exc:
            await model_mod.download(http, tmp_path / "b", spec)
    assert exc.value.code == "too_large"


# --- the service ----------------------------------------------------------------------


class FakeEmbedder:
    """Bags of words as vectors: deterministic, no numpy."""

    id = "fake@1"

    def embed(self, texts: Sequence[str]) -> list[set[str]]:
        return [set(words(t)) for t in texts]

    def scores(self, vectors: list[set[str]], query: str) -> list[float]:
        q = set(words(query))
        return [len(q & v) / len(q) if q else 0.0 for v in vectors]  # share of the words


class Store:
    def __init__(self) -> None:
        self.on = False

    def local_model(self) -> bool:
        return self.on

    async def set_local_model(self, value: bool, user_id: str) -> bool:
        changed, self.on = self.on != value, value
        return changed


def _service(
    tmp_path: Path, *, installed: bool = True, loader: Any = None, fetch: Any = None
) -> LocalModel:
    async def fake_fetch(_http: Any, data_dir: Path) -> None:
        directory = data_dir / "models" / model_mod.BGE_SMALL.id
        directory.mkdir(parents=True, exist_ok=True)

    lm = LocalModel(
        tmp_path,
        Store(),  # type: ignore[arg-type]
        loader=loader or (lambda _d: FakeEmbedder()),
        fetch=fetch or fake_fetch,
        installed=lambda: installed,
    )
    return lm


NAMES = [("fortinet", "fortios"), ("palo alto networks", "pan-os"), ("vmware", "esxi")]


async def _ready(lm: LocalModel, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("teufelsberg.embed.service.verify", lambda _d: None)
    await lm.set_enabled(True, "u1")
    assert lm.task is not None
    await lm.task


async def test_off_gives_nothing_and_on_suggests_from_the_names_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lm = _service(tmp_path)
    assert await lm.closest("k", ("s",), NAMES, "palo alto firewall", 3) == []
    await _ready(lm, monkeypatch)
    assert lm.state == "ready"
    # the first query starts computing the names' vectors and answers nothing yet
    assert await lm.closest("k", ("s",), NAMES, "palo alto firewall", 3) == []
    await lm.wait_built()
    found = await lm.closest("k", ("s",), NAMES, "palo alto firewall", 3)
    assert found == [("palo alto networks", "pan-os")]  # below the threshold: left out
    assert set(found) <= set(NAMES)
    # names changed: computed again before answering
    assert await lm.closest("k", ("t",), NAMES, "palo alto firewall", 3) == []
    lm.disable()
    assert lm.state == "off"
    assert await lm.closest("k", ("t",), NAMES, "palo alto", 3) == []
    lm.close()


async def test_it_fails_quietly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    lm = _service(tmp_path, installed=False)
    await lm.set_enabled(True, "u1")
    assert lm.task is not None
    await lm.task
    assert lm.state == "unavailable"

    def broken(_d: Path) -> Any:
        raise RuntimeError("bad file")

    lm = _service(tmp_path, loader=broken)
    await _ready(lm, monkeypatch)
    assert lm.state == "failed"
    assert "could not be loaded" in (lm.reason or "")
    assert await lm.closest("k", ("s",), NAMES, "fortios", 3) == []

    async def unreachable(_http: Any, _d: Path) -> None:
        raise ModelError("unreachable", "Hugging Face could not be reached: ConnectError")

    monkeypatch.setattr("teufelsberg.embed.service.verify", lambda _d: "model.onnx is missing")
    lm = _service(tmp_path / "x", fetch=unreachable)
    await lm.set_enabled(True, "u1")
    assert lm.task is not None
    await lm.task
    assert (lm.state, lm.reason) == ("failed", "Hugging Face could not be reached: ConnectError")

    class Slow(FakeEmbedder):
        def scores(self, vectors: list[set[str]], query: str) -> list[float]:
            raise ValueError("boom")

    lm = _service(tmp_path, loader=lambda _d: Slow())
    await _ready(lm, monkeypatch)
    await lm.closest("k", ("s",), NAMES, "fortios", 3)
    await lm.wait_built()
    assert await lm.closest("k", ("s",), NAMES, "fortios", 3) == []  # an error: nothing
    lm.close()


async def test_too_many_waiting_queries_go_on_without_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lm = _service(tmp_path)
    await _ready(lm, monkeypatch)
    await lm.closest("k", ("s",), NAMES, "fortios", 3)
    await lm.wait_built()
    lm.waiting = 4
    assert await lm.closest("k", ("s",), NAMES, "fortios", 3) == []
    lm.waiting = 0
    assert await lm.closest("k", ("s",), NAMES, "fortinet fortios", 3) == [("fortinet", "fortios")]
    lm.close()


# --- in the product ---------------------------------------------------------------------


def _with_model(c: TestClient, monkeypatch: pytest.MonkeyPatch) -> LocalModel:
    rt = runtime_of(c)
    assert rt.local_model is not None
    lm = rt.local_model
    lm.loader = lambda _d: FakeEmbedder()
    lm.installed = lambda: True
    monkeypatch.setattr("teufelsberg.embed.service.verify", lambda _d: None)
    return lm


def test_the_switch_is_for_admins_audited_and_off_by_default(
    make_client: Callable[..., TestClient],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    c = _client(make_client)
    lm = _with_model(c, monkeypatch)
    view = c.get("/api/v1/settings/local-model").json()
    assert (view["enabled"], view["state"], view["license"]) == (False, "off", "MIT")
    r = c.put("/api/v1/settings/local-model", json={"enabled": True})
    assert r.status_code == 200, r.text

    async def ready() -> None:
        assert lm.task is not None
        await lm.task

    call(c, ready)
    assert c.get("/api/v1/settings/local-model").json()["state"] == "ready"

    async def audit() -> list[AuditEntry]:
        async with runtime_of(c).sessionmaker() as s:
            q = select(AuditEntry).where(AuditEntry.action == "local_model.changed")
            return list(await s.scalars(q))

    (entry,) = call(c, audit)
    assert entry.details["enabled"] is True
    page = c.get("/settings/ai").text
    assert "Local model" in page
    assert "Turn off" in page
    token = c.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
    auth = {"Authorization": f"Bearer {token}"}
    assert c.get("/api/v1/settings/local-model", headers=auth).status_code == 403


def test_the_model_fills_the_places_the_other_searches_leave(
    make_client: Callable[..., TestClient],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    c = _client(make_client)
    _names(c, "kev", {("palo alto networks", "pan-os"): 14, ("fortinet", "fortios"): 9})
    lm = _with_model(c, monkeypatch)
    c.put("/api/v1/settings/local-model", json={"enabled": True})

    async def ready() -> None:
        assert lm.task is not None
        await lm.task

    call(c, ready)
    q = {"q": "Palo Alto firewall", "limit": 5}
    first = c.get("/api/v1/inventory/names", params=q).json()
    assert all(n["match"] != "model" for n in first)  # the vectors are being computed
    call(c, lm.wait_built)
    found = c.get("/api/v1/inventory/names", params=q).json()
    model = [n for n in found if n["match"] == "model"]
    assert model[0]["vendor"] == "palo alto networks"
    assert model[0]["entries"] == {"kev": 14}
    kinds = [n["match"] for n in found]
    assert kinds == sorted(kinds, key=["exact", "approximate", "model"].index)
    preview = c.get(
        "/settings/inventory/names/preview", params={"vendor": "Palo Alto", "product": "firewall"}
    )
    assert "suggested by the local model" in preview.text
    # off again: no suggestion from it
    c.put("/api/v1/settings/local-model", json={"enabled": False})
    again = c.get("/api/v1/inventory/names", params=q).json()
    assert all(n["match"] != "model" for n in again)


def test_the_command_line_installs_an_offline_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from teufelsberg.__main__ import main

    spec = _spec(FILES)
    monkeypatch.setattr(model_mod, "BGE_SMALL", spec)
    src = tmp_path / "copy"
    src.mkdir()
    for name, body in FILES.items():
        (src / name).write_bytes(body)
    data = tmp_path / "data"
    monkeypatch.setenv("SEETACT_DATA_DIR", str(data))
    assert main(["model", "install", "--from", str(src)]) == 0
    assert verify(data / "models" / "tiny", spec) is None
    assert main(["model", "status"]) == 0
    assert "checked" in capsys.readouterr().out
    (src / "vocab.txt").write_bytes(b"x")
    assert main(["model", "install", "--from", str(src)]) == 1
