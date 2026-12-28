"""YAML loading with libyaml's parser: the same results and the same safety as safe_load."""

from __future__ import annotations

from importlib.resources import files

import pytest
import yaml

from teufelsberg import yamlload


def _shipped() -> list[str]:
    texts = []
    for package, folder in (
        ("teufelsberg.engine", "rules"),
        ("teufelsberg.engine", "fields"),
        ("teufelsberg", "guides"),
    ):
        root = files(package).joinpath(folder)
        texts += [p.read_text("utf-8") for p in root.iterdir() if p.name.endswith(".yaml")]
    return texts


def test_shipped_files_load_as_with_safe_load() -> None:
    texts = _shipped()
    assert len(texts) > 50
    for text in texts:
        assert yamlload.safe_load(text) == yaml.safe_load(text)


def test_python_tags_are_refused() -> None:
    with pytest.raises(yaml.YAMLError):
        yamlload.safe_load("!!python/object/apply:os.system ['true']")


def test_invalid_yaml_raises_yaml_error() -> None:
    with pytest.raises(yaml.YAMLError):
        yamlload.safe_load("a: [1, 2")
