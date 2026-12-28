"""The sentinel's channels (ADR 0065): webhook, a program of yours, a spool folder; the
short form, grouping, escalation, channels that stop delivering and periodic tests."""

from __future__ import annotations

import json
import os
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest

from teufelsberg.sentinel.config import SentinelSettings
from teufelsberg.sentinel.service import Sentinel
from teufelsberg.sentinel.short import MAX_BYTES, short

from .test_sentinel import HOOK_SECRET, SECRET, Clock, Hook, heartbeat, send

# A POSIX shell program, not Python: with the clean environment an exec channel gives,
# a Python built with a shared libpython (as on CI runners) cannot even start.
PROGRAM = r"""#!/bin/sh
out="$1"
mode="${2:-ok}"
doc=$(cat)
{
  printf 'ARGS'
  for a in "$@"; do printf '\037%s' "$a"; done
  printf '\036SHORT\037%s' "$SEETACT_SHORT"
  printf '\036ENV'
  env | cut -d= -f1 | while read -r name; do printf '\037%s' "$name"; done
  printf '\036DOC\037%s\n' "$doc"
} >> "$out"
if [ "$mode" = slow ]; then sleep 5; fi
if [ "$mode" = fail ]; then exit 3; fi
exit 0
"""


@pytest.fixture
def base(tmp_path: Path) -> dict[str, Any]:
    (tmp_path / "secret").write_text(SECRET, encoding="utf-8")
    (tmp_path / "hook").write_text(HOOK_SECRET, encoding="utf-8")
    (tmp_path / "program.sh").write_text(PROGRAM, encoding="utf-8")
    (tmp_path / "spool").mkdir()
    return {"secret_file": tmp_path / "secret", "state_dir": tmp_path / "state"}


def _webhook(tmp_path: Path, name: str = "team", **kw: Any) -> dict[str, Any]:
    return {
        "name": name,
        "url": "https://hooks.example.com/sentinel",
        "secret_file": tmp_path / "hook",
        **kw,
    }


def _exec(tmp_path: Path, *args: str, name: str = "radio", **kw: Any) -> dict[str, Any]:
    out = str(tmp_path / f"{name}.log")
    return {
        "name": name,
        "kind": "exec",
        "command": ["/bin/sh", str(tmp_path / "program.sh"), out, *args],
        **kw,
    }


def _make(
    base: dict[str, Any], channels: list[dict[str, Any]], **kw: Any
) -> tuple[Sentinel, Clock, Hook]:
    clock, hook = Clock(), Hook()
    cfg = SentinelSettings.model_validate({**base, "channels": channels, **kw})
    return Sentinel(cfg, transport=httpx.MockTransport(hook.handler), clock=clock), clock, hook


def _lines(path: Path) -> list[dict[str, Any]]:
    """What the program recorded, one run a line."""
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").split("\n"):
        if not line:
            continue
        fields = {}
        for record in line.split("\x1e"):
            label, *values = record.split("\x1f")
            fields[label] = values
        out.append(
            {
                "argv": fields["ARGS"],
                "short": fields["SHORT"][0] if fields["SHORT"] else None,
                "env": sorted(fields["ENV"]),
                "kind": json.loads(fields["DOC"][0])["kind"],
            }
        )
    return out


# --- configuration -----------------------------------------------------------------------


def test_channel_kinds_are_checked(base: dict[str, Any], tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="absolute path"):
        SentinelSettings.model_validate(
            {**base, "channels": [{"name": "x", "kind": "exec", "command": ["notify-send"]}]}
        )
    with pytest.raises(ValueError, match="kind"):
        SentinelSettings.model_validate(
            {**base, "channels": [{"name": "x", "kind": "pager", "url": "https://x"}]}
        )
    cfg = SentinelSettings.model_validate(
        {
            **base,
            "channels": [
                _webhook(tmp_path),  # no kind: a webhook, as before
                {"name": "box", "kind": "spool", "directory": tmp_path / "spool"},
            ],
        }
    )
    assert [c.kind for c in cfg.channels] == ["webhook", "spool"]


# --- a program of yours ------------------------------------------------------------------


async def test_a_program_gets_the_alert_without_a_shell(
    base: dict[str, Any], tmp_path: Path
) -> None:
    sentinel, clock, _hook = _make(base, [_exec(tmp_path, "; rm -rf /tmp/x", "$(id)")])
    await sentinel.tick()
    clock.advance(200)
    await sentinel.tick()
    (line,) = _lines(tmp_path / "radio.log")
    assert line["argv"][1:] == ["; rm -rf /tmp/x", "$(id)"]  # literal: no shell
    assert line["kind"] == "silent"
    assert line["short"].startswith("SEETACT ALARM silent")
    # a clean environment: the sentinel's own variables never reach the program
    assert "SEETACT_SENTINEL_CONFIG" not in line["env"]
    assert sentinel.state.outbox == []


async def test_a_failing_or_slow_program_is_retried(base: dict[str, Any], tmp_path: Path) -> None:
    sentinel, clock, _hook = _make(
        base,
        [
            _exec(tmp_path, "fail", name="failing"),
            _exec(tmp_path, "slow", name="slow", timeout_s=0.5),
        ],
    )
    await sentinel.tick()
    clock.advance(200)
    await sentinel.tick()
    errors = sorted(r["last_error"] for r in sentinel.state.outbox)
    assert errors == ["exit_3", "timeout"]


# --- a spool folder ----------------------------------------------------------------------


async def test_a_spool_file_and_a_folder_nobody_empties(
    base: dict[str, Any], tmp_path: Path
) -> None:
    spool = tmp_path / "spool"
    sentinel, clock, hook = _make(
        base,
        [
            _webhook(tmp_path),
            {"name": "box", "kind": "spool", "directory": spool, "stale_after_s": 60},
        ],
    )
    await sentinel.tick()
    clock.advance(200)
    await sentinel.tick()
    (written,) = [p for p in spool.iterdir() if not p.name.startswith(".")]
    doc = json.loads(written.read_text(encoding="utf-8"))
    assert doc["kind"] == "silent"
    assert doc["short"].startswith("SEETACT ALARM")
    old = clock.now.timestamp() - 120
    os.utime(written, (old, old))
    await sentinel.tick()
    assert hook.kinds() == ["silent", "channel_down"]  # told on the other channel
    written.unlink()
    for p in spool.iterdir():
        p.unlink()
    await sentinel.tick()
    assert hook.kinds()[-1] == "channel_up"


# --- the short form ----------------------------------------------------------------------


def test_the_short_form_is_short_ascii_and_impersonal() -> None:
    payload = {
        "kind": "signal",
        "severity": "critical",
        "at": "2026-12-12T18:42:00+00:00",
        "text": "seetact reports something from 203.0.113.7 by mario.rossi",
        "details": {
            "signal": "seetact.decoy.used",
            "sites": ["nörth", "south", "east", "west"] * 10,
            "count": 1,
        },
    }
    text = short(payload, "7f3a9c")
    assert text.startswith("SEETACT CRIT signal seetact.decoy.used nrth,south,east+37 18:42Z")
    assert text.endswith("id=7f3a")
    assert len(text.encode("ascii")) <= MAX_BYTES
    assert "203.0.113.7" not in text
    assert "mario" not in text


# --- grouping, escalation, channels down, tests -----------------------------------------


async def test_a_narrow_channel_groups_but_never_holds_a_critical(
    base: dict[str, Any], tmp_path: Path
) -> None:
    sentinel, clock, _hook = _make(base, [_exec(tmp_path, name="radio", min_interval_s=600)])
    signals = [{"type": "seetact.admin.created", "sites": ["north"], "count": 1}]
    await send(sentinel, clock, heartbeat(0, signals=signals))
    for n in range(1, 5):
        await send(sentinel, clock, heartbeat(n, signals=signals))
    decoy = [{"type": "seetact.decoy.used", "sites": ["north"], "count": 1}]
    await send(sentinel, clock, heartbeat(5, signals=decoy))
    assert [x["short"].split()[1] for x in _lines(tmp_path / "radio.log")] == ["ALARM", "CRIT"]
    clock.advance(601)
    await sentinel.tick()
    last = _lines(tmp_path / "radio.log")[-1]
    assert "+4more" in last["short"]


async def test_escalation_reaches_the_next_channel_only_when_needed(
    base: dict[str, Any], tmp_path: Path
) -> None:
    sentinel, clock, hook = _make(
        base,
        [_exec(tmp_path, "fail", name="first"), _webhook(tmp_path, name="second")],
        escalation={"after_s": 300},
    )
    await sentinel.tick()
    clock.advance(200)
    await sentinel.tick()
    assert hook.received == []  # the first channel's turn
    clock.advance(301)
    await sentinel.deliver()
    assert "silent" in hook.kinds()


async def test_escalation_stops_when_the_first_channel_delivers(
    base: dict[str, Any], tmp_path: Path
) -> None:
    sentinel, clock, hook = _make(
        base,
        [_exec(tmp_path, name="first"), _webhook(tmp_path, name="second")],
        escalation={"after_s": 300},
    )
    await sentinel.tick()
    clock.advance(200)
    await sentinel.tick()
    clock.advance(301)
    await sentinel.deliver()
    assert hook.received == []
    assert len(_lines(tmp_path / "first.log")) == 1


async def test_a_channel_that_stops_delivering_is_reported_on_the_others(
    base: dict[str, Any], tmp_path: Path
) -> None:
    sentinel, clock, hook = _make(base, [_exec(tmp_path, "fail", name="radio"), _webhook(tmp_path)])
    await sentinel.tick()
    clock.advance(200)
    await sentinel.tick()
    for _ in range(3):
        clock.advance(3600)
        await sentinel.deliver()
    assert hook.kinds() == ["silent", "channel_down"]
    assert hook.received[-1]["details"]["channel"] == "radio"


async def test_periodic_tests_reach_every_channel(base: dict[str, Any], tmp_path: Path) -> None:
    sentinel, clock, hook = _make(
        base, [_exec(tmp_path, name="radio"), _webhook(tmp_path)], test_every_h=24
    )
    await send(sentinel, clock, heartbeat(0))
    await sentinel.tick()
    clock.advance(3600)
    await send(sentinel, clock, heartbeat(1))
    await sentinel.tick()
    assert hook.kinds() == ["test"]
    assert [x["kind"] for x in _lines(tmp_path / "radio.log")] == ["test"]
    clock.advance(timedelta(hours=24).total_seconds())
    await send(sentinel, clock, heartbeat(2))
    await sentinel.tick()
    assert hook.kinds() == ["test", "test"]
