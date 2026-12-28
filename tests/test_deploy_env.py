"""Every setting the shipped deploy files pass loads, with its default value, the way the
image reads it from the environment (rule 10 of docs/development.md; rc9's stack passed an empty
list the image could not read, and the service never started)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from teufelsberg.config import load_settings

DEPLOY = Path(__file__).resolve().parent.parent / "deploy"
FILES = [
    DEPLOY / "swarm" / "stack.yml",
    DEPLOY / "compose" / "docker-compose.yml",
    DEPLOY / "compose" / "docker-compose.published.yml",
]
# paths to files the container mounts, and the bootstrap account: not settings to load here
NOT_SETTINGS = re.compile(r"^SEETACT_(CONFIG|ADMIN_.*|.*_FILE)$")


def _environment(path: Path) -> dict[str, str]:
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    env: Any = doc["services"]["teufelsberg"].get("environment") or {}
    out: dict[str, str] = {}
    for name, value in dict(env).items():
        text = "" if value is None else str(value)
        # "${VAR:-default}" as Compose and Swarm resolve it when VAR is not set
        text = re.sub(r"\$\{[A-Z_]+:-([^}]*)\}", r"\1", text)
        text = re.sub(r"\$\{[A-Z_]+\}", "", text)
        out[name] = text
    return out


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_the_shipped_environment_loads(path: Path) -> None:
    env = {k: v for k, v in _environment(path).items() if not NOT_SETTINGS.match(k)}
    assert env, "no settings found: the test reads the wrong place"
    load_settings(None, environ=env)


def test_k8s_passes_only_files_and_the_account() -> None:
    text = (DEPLOY / "k8s" / "deployment.yaml").read_text(encoding="utf-8")
    names = re.findall(r"name: (SEETACT_[A-Z_]+)", text)
    assert names
    assert all(NOT_SETTINGS.match(n) for n in names)
