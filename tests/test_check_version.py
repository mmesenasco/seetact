"""Release tags and the package version (scripts/check_version.py)."""

from __future__ import annotations

import importlib.util
import sys
import tomllib
from pathlib import Path
from types import ModuleType

import pytest

import teufelsberg

ROOT = Path(__file__).resolve().parent.parent


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "check_version", ROOT / "scripts" / "check_version.py"
    )
    assert spec
    assert spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["check_version"] = module
    spec.loader.exec_module(module)
    return module


cv = _script()


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("v0.1.0-rc3", "0.1.0rc3"),
        ("0.1.0rc3", "0.1.0rc3"),
        ("v0.1.0.rc3", "0.1.0rc3"),
        ("v1.2.0", "1.2.0"),
        ("v1.0.0-beta.2", "1.0.0b2"),
        ("v1.0.0-alpha1", "1.0.0a1"),
        ("main", None),
        ("v1.0.0-foo", None),
    ],
)
def test_normalize(text: str, expected: str | None) -> None:
    assert cv.normalize(text) == expected


def _project(tmp_path: Path, version: str) -> Path:
    (tmp_path / "pyproject.toml").write_text(
        f'[project]\nname = "x"\nversion = "{version}"\n', encoding="utf-8"
    )
    return tmp_path


def test_matching_and_mismatched_tags(tmp_path: Path) -> None:
    root = _project(tmp_path, "0.1.0rc3")
    assert cv.check("v0.1.0-rc3", root) is None
    problem = cv.check("v0.1.0-rc3", _project(tmp_path, "0.1.0rc2"))
    assert problem is not None
    assert "pyproject.toml says 0.1.0rc2" in problem
    assert 'version = "0.1.0rc3"' in problem
    assert "not a release tag" in str(cv.check("nightly", root))


def test_the_package_reports_the_pyproject_version() -> None:
    with (ROOT / "pyproject.toml").open("rb") as f:
        declared = tomllib.load(f)["project"]["version"]
    # From the installed metadata: reinstall (uv pip install -e .) after a version bump.
    assert teufelsberg.__version__ == declared


def test_cli(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    current = cv.package_version()
    assert cv.main(["check_version.py", f"v{current}"]) == 0
    assert cv.main(["check_version.py", "v99.0.0"]) == 1
    assert "pyproject.toml says" in capsys.readouterr().err
    monkeypatch.delenv("GITHUB_REF_NAME", raising=False)
    assert cv.main(["check_version.py"]) == 2
