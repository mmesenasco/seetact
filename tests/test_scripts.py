"""The repository scripts: changelog fragments."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).parent.parent


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


changelog = _load("changelog")


def test_every_fragment_in_the_repository_is_well_formed() -> None:
    assert changelog.problems(changelog.fragments(ROOT / "changes")) == []


def test_fragments_are_collected_newest_first(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("not a fragment")
    (tmp_path / "99-old.md").write_text("### Fixed — old\n- a\n")
    (tmp_path / "108-new.md").write_text("### Added — new\n- b\n")
    (tmp_path / "feat-branch.md").write_text("### Changed — unnumbered\n- c\n")
    paths = changelog.fragments(tmp_path)
    assert [p.name for p in paths] == ["feat-branch.md", "108-new.md", "99-old.md"]
    before = "# Changelog\n\n## Unreleased\n\n### Added — earlier\n- x\n\n## 0.1.0\n"
    after = changelog.collect(before, paths)
    assert (
        after.index("unnumbered") < after.index("new") < after.index("old") < after.index("earlier")
    )
    assert after.index("earlier") < after.index("## 0.1.0")


def test_a_fragment_without_a_heading_is_reported(tmp_path: Path) -> None:
    (tmp_path / "1-bad.md").write_text("- just a bullet\n")
    assert changelog.problems(changelog.fragments(tmp_path)) == [
        "1-bad.md: must start with '### Added|Changed|Fixed|Removed — …'"
    ]
