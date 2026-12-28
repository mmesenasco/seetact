"""The two compose files differ only in where the image comes from."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

COMPOSE = Path(__file__).resolve().parent.parent / "deploy" / "compose"


def _service(name: str) -> dict[str, Any]:
    doc = yaml.safe_load((COMPOSE / name).read_text(encoding="utf-8"))
    return dict(doc["services"]["teufelsberg"])


def test_published_compose_matches_the_build_one() -> None:
    built, published = _service("docker-compose.yml"), _service("docker-compose.published.yml")
    assert "build" not in published
    assert published.pop("image").startswith("ghcr.io/mmesenasco/seetact:${TB_IMAGE_TAG:-")
    built.pop("build")
    built.pop("image")
    assert built == published
