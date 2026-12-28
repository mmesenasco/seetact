# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""YAML loading for shipped files and operator configuration.

``safe_load`` with libyaml's parser when PyYAML has it (its wheels do): the same safe
constructors, several times faster. Loading the rule and guide libraries is most of the
time an app takes to start."""

from __future__ import annotations

from typing import Any

import yaml

_LOADER: Any = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def safe_load(text: str) -> Any:
    """Like ``yaml.safe_load``; raises ``yaml.YAMLError`` for invalid YAML."""
    return yaml.load(text, Loader=_LOADER)  # noqa: S506 - a safe loader
