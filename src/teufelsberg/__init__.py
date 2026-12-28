# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Teufelsberg — self-hosted security operations layer."""

from importlib.metadata import PackageNotFoundError, version

# The version is set in pyproject.toml only; CI refuses a release tag that does not
# match it (scripts/check_version.py).
try:
    __version__ = version("teufelsberg")
except PackageNotFoundError:  # running from a checkout that was never installed
    __version__ = "0+unknown"
