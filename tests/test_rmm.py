"""Remote-access tool catalogue (LOLRMM extract) and its generator."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import ModuleType

import pytest

from teufelsberg.plugins.rmm import catalogue, executable, tool_for

ROOT = Path(__file__).resolve().parent.parent


def _generator() -> ModuleType:
    spec = importlib.util.spec_from_file_location("lolrmm", ROOT / "scripts" / "lolrmm.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_catalogue_says_where_it_comes_from() -> None:
    data = catalogue()
    assert data["licence"] == "Apache-2.0"
    assert "LOLRMM" in data["source"]
    assert data["commit"]
    assert len(data["tools"]) > 200
    notices = (ROOT / "THIRD-PARTY-NOTICES.md").read_text()
    assert "LOLRMM" in notices
    assert data["commit"] in notices  # the notice names the extract it covers


@pytest.mark.parametrize(
    ("service", "image", "tool"),
    [
        ("AnyDesk", '"C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe" --service', "AnyDesk"),
        ("TeamViewer", "C:\\Program Files\\TeamViewer\\TeamViewer_Service.exe", "TeamViewer"),
        ("ScreenConnect Client (0123456789abcdef)", None, "ScreenConnect"),
        ("something", "C:\\Tools\\RustDesk\\rustdesk.exe --service", "RustDesk"),
    ],
)
def test_well_known_tools_are_recognised(service: str, image: str | None, tool: str) -> None:
    assert tool_for(service, image) == tool


@pytest.mark.parametrize(
    ("service", "image"),
    [
        ("Windows Update", "C:\\Windows\\System32\\svchost.exe -k netsvcs"),
        ("Desktop Window Manager", "C:\\Windows\\System32\\dwm.exe"),
        ("Vendor Agent", "C:\\Program Files\\Vendor\\agent.exe"),
        ("Setup", "C:\\Temp\\setup.exe"),
        ("PSEXESVC", "C:\\Windows\\PSEXESVC.exe"),
        ("WinRing0_1_2_0", "C:\\Program Files\\HWMonitor\\WinRing0x64.sys"),
        (None, None),
    ],
)
def test_ordinary_services_are_not(service: str | None, image: str | None) -> None:
    assert tool_for(service, image) is None


def test_the_executable_of_an_image_path() -> None:
    assert executable('"C:\\A B\\Tool.EXE" -x') == "tool.exe"
    assert executable("no executable here") is None


def test_the_generator_filters_generic_and_short_names(tmp_path: Path) -> None:
    (tmp_path / "yaml").mkdir()
    (tmp_path / "yaml" / "x.yaml").write_text(
        "Name: Example Remote\n"
        "Details:\n"
        "  PEMetadata:\n"
        "    - Filename: ExampleRemote.exe\n"
        "    - Filename: agent.exe\n"
        "    - Filename: rd.exe\n"
        "  InstallationPaths: ['C:\\\\Program Files\\\\Ex\\\\exsvc.exe', 'C:\\\\Ex\\\\*.exe']\n"
        "Artifacts:\n"
        "  EventLog:\n"
        "    - {EventID: 7045, ServiceName: 'Example Remote (<id>)',\n"
        "       ImagePath: 'C:\\\\Ex\\\\exhost.exe'}\n"
        "    - {EventID: 7045, ServiceName: 'WinRing0_1_2_0'}\n"
    )
    (tmp_path / "yaml" / "y.yaml").write_text(
        "Name: Only Generic\nDetails: {PEMetadata: {Filename: setup.exe}}\n"
    )
    data = _generator().build(tmp_path)
    assert data["licence"] == "Apache-2.0"
    assert data["tools"] == [
        {
            "name": "Example Remote",
            "files": ["exampleremote.exe", "exhost.exe", "exsvc.exe"],
            "services": ["example remote*"],
        }
    ]
    json.dumps(data)
