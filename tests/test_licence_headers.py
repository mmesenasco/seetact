"""The published code says what licence it is under (ADR 0024, ADR 0074)."""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SPDX = "# SPDX-License-Identifier: AGPL-3.0-only"
COPYRIGHT = "# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco"
SOURCES = sorted([*ROOT.joinpath("src").rglob("*.py"), *ROOT.joinpath("scripts").glob("*.py")])


def _header(path: Path) -> list[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    if lines and lines[0].startswith("#!"):
        lines = lines[1:]
    return lines[:2]


def test_licence_file_is_the_agpl() -> None:
    text = ROOT.joinpath("LICENSE").read_text(encoding="utf-8")
    assert text.lstrip().startswith("GNU AFFERO GENERAL PUBLIC LICENSE")
    assert "Version 3, 19 November 2007" in text


def test_project_metadata_names_the_licence() -> None:
    assert 'license = { text = "AGPL-3.0-only" }' in ROOT.joinpath("pyproject.toml").read_text(
        encoding="utf-8"
    )


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: str(p.relative_to(ROOT)))
def test_source_file_carries_spdx_header(path: Path) -> None:
    assert _header(path) == [COPYRIGHT, SPDX], f"{path} must start with the two SPDX lines"


def test_contributions_need_the_cla() -> None:
    contributing = ROOT.joinpath("CONTRIBUTING.md").read_text(encoding="utf-8")
    assert "CLA.md" in contributing
    assert ROOT.joinpath("CLA.md").is_file()
    assert ROOT.joinpath("SECURITY.md").is_file()
